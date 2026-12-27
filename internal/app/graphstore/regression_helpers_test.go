package graphstore

// The graph regression suite's helpers: running a query on the native engine
// and rendering its answer canonically, the fixture graph, and error classes.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// parityResult is one query's answer, as the suite compares it.
type parityResult struct {
	class   string
	err     string
	cols    []string
	rows    [][]any
	iterErr string // a failure while reading rows, by class
}

// parityQueryTimeout bounds each query on either engine. Under -race it is
// 30s: generated/large 0074 takes 0.7s plainly and about 5s raced, and on a
// loaded CI runner it passed 10s and read as bounded instead of its golden
// rows. The scale stops at 3 because the heavy queries that end at the memory
// bound run until the clock stops them; at the full raceSlowdown each costs
// up to 100s and the package nears the race step's 20m timeout.
const parityQueryTimeout = 10 * time.Second * min(raceSlowdown, 3)

// builtAtRE masks _SchemaMeta's build time, which differs per engine open.
var builtAtRE = regexp.MustCompile(`"built_at":"[^"]*"`)

func runParityQuery(eng GraphEngine, q string, params map[string]any, untrusted bool) parityResult {
	return runParityQueryBudget(eng, q, params, untrusted, cypherResultBudget)
}

func runParityQueryBudget(eng GraphEngine, q string, params map[string]any, untrusted bool, budget ResultBudget) parityResult {
	var out parityResult
	run := func(gq GraphQuerier) error {
		var res ResultRows
		var err error
		if untrusted {
			res, err = gq.QueryUntrusted(q, budget)
		} else {
			res, err = gq.Query(q, params)
		}
		if err != nil {
			out.class, out.err = errorClass(err), err.Error()
			return nil
		}
		defer res.Close()
		out = readParityRows(res)
		return nil
	}
	var err error
	if untrusted {
		err = eng.ReadCypher(context.Background(), parityQueryTimeout, run)
	} else {
		err = eng.Read(context.Background(), parityQueryTimeout, run)
	}
	if err != nil {
		out.class, out.err = errorClass(err), err.Error()
	}
	return out
}

func readParityRows(res ResultRows) parityResult {
	out := parityResult{class: "ok", cols: res.Columns()}
	for res.HasNext() {
		vals, err := res.Next()
		if err != nil {
			out.iterErr = errorClass(err)
			break
		}
		out.rows = append(out.rows, slices.Clone(vals))
	}
	return out
}

// cellString renders a value canonically, type included: two cells are equal
// exactly when the engines returned the same value of the same Go type and
// it encodes to the same JSON.
func cellString(v any) string {
	var b strings.Builder
	writeCell(&b, v)
	enc, err := json.Marshal(v)
	if err != nil {
		enc = []byte("json-error: " + err.Error())
	}
	b.WriteString(" ~ ")
	b.WriteString(builtAtRE.ReplaceAllString(string(enc), `"built_at":"*"`))
	return b.String()
}

func writeCell(b *strings.Builder, v any) {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case string:
		b.WriteString(strconv.Quote(t))
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		fmt.Fprintf(b, "%T(%v)", t, t)
	case float32:
		fmt.Fprintf(b, "float32(%s)", strconv.FormatFloat(float64(t), 'g', -1, 32))
	case float64:
		fmt.Fprintf(b, "float64(%s)", strconv.FormatFloat(t, 'g', -1, 64))
	case *big.Int:
		fmt.Fprintf(b, "bigint(%s)", t.String())
	case time.Time:
		fmt.Fprintf(b, "time(%s)", t.UTC().Format(time.RFC3339Nano))
	case []byte:
		fmt.Fprintf(b, "bytes(%x)", t)
	case []any:
		b.WriteString("[")
		for i, e := range t {
			if i > 0 {
				b.WriteString(", ")
			}
			writeCell(b, e)
		}
		b.WriteString("]")
	case map[string]any:
		b.WriteString("struct")
		writeProps(b, t, false)
	case []explore.MapEntry:
		b.WriteString("map{")
		for i, e := range t {
			if i > 0 {
				b.WriteString(", ")
			}
			writeCell(b, e.Key)
			b.WriteString(": ")
			writeCell(b, e.Value)
		}
		b.WriteString("}")
	case explore.ElementID:
		fmt.Fprintf(b, "eid(%d:%d)", t.TableID, t.Offset)
	case explore.NodeValue:
		fmt.Fprintf(b, "node(%s eid(%d:%d) ", t.Label, t.ID.TableID, t.ID.Offset)
		writeProps(b, t.Properties, t.Label == "_SchemaMeta")
		b.WriteString(")")
	case explore.RelValue:
		fmt.Fprintf(b, "rel(%s eid(%d:%d) eid(%d:%d)->eid(%d:%d) ", t.Label, t.ID.TableID, t.ID.Offset,
			t.SourceID.TableID, t.SourceID.Offset, t.DestinationID.TableID, t.DestinationID.Offset)
		writeProps(b, t.Properties, false)
		b.WriteString(")")
	case explore.PathValue:
		b.WriteString("path[")
		for i, n := range t.Nodes {
			if i > 0 {
				writeCell(b, t.Relationships[i-1])
			}
			writeCell(b, n)
		}
		b.WriteString("]")
	default:
		fmt.Fprintf(b, "%T(%#v)", t, t)
	}
}

func writeProps(b *strings.Builder, m map[string]any, maskBuiltAt bool) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(k + ": ")
		if maskBuiltAt && k == "built_at" {
			b.WriteString("*")
			continue
		}
		writeCell(b, m[k])
	}
	b.WriteString("}")
}

// loadEngine loads a fixture through loadGraph, the production load path.
func loadEngine(t testing.TB, eng GraphEngine, assets []asset.Asset, edges []asset.Edge, sigs map[string]NodeSignals) {
	t.Helper()
	ld, err := eng.Load()
	require.NoError(t, err)
	defer ld.Close()
	_, err = loadGraph(context.Background(), ld, assets, edges, newReachOverlay(nil, edges, time.Time{}), sigs, true, nil, nil)
	require.NoError(t, err)
}

// parityFixture is copyFixture plus the shapes the quirks need: DSPM
// classification, a security-group self-loop, parallel rels and an owner.
func parityFixture() ([]asset.Asset, []asset.Edge, map[string]NodeSignals) {
	assets, edges, sigs := copyFixture()
	assets = append(assets,
		asset.Asset{ID: "s3-1", Name: "bucket", Type: "s3_bucket", Provider: "aws", RiskScore: 40},
		asset.Asset{ID: "sg-1", Name: "sg one", Type: "security_group", Provider: "aws"},
		asset.Asset{ID: "sg-2", Name: "", Type: "security_group", Provider: "aws", RiskScore: 10},
		asset.Asset{ID: "acct-1", Name: "acct", Type: "cloud_account", Provider: "aws"},
	)
	edges = append(edges,
		asset.Edge{SrcID: "s3-1", SrcType: "s3_bucket", DstID: "dataclass:pii", DstType: "data_class", EdgeType: "contains_data", Properties: map[string]string{"classification": "pii", "confidence": "high"}},
		asset.Edge{SrcID: "s3-1", SrcType: "s3_bucket", DstID: "dataclass:pci", DstType: "data_class", EdgeType: "contains_data", Properties: map[string]string{"classification": "pci"}},
		asset.Edge{SrcID: "s3-1", SrcType: "s3_bucket", DstID: "sg-1", DstType: "security_group", EdgeType: "connected_via_sg"},
		asset.Edge{SrcID: "ec2-1", SrcType: "ec2_instance", DstID: "sg-1", DstType: "security_group", EdgeType: "connected_via_sg"},
		asset.Edge{SrcID: "ec2-1", SrcType: "ec2_instance", DstID: "sg-1", DstType: "security_group", EdgeType: "connected_via_sg"},
		asset.Edge{SrcID: "sg-2", SrcType: "security_group", DstID: "sg-2", DstType: "security_group", EdgeType: "connected_via_sg"},
		asset.Edge{SrcID: "acct-1", SrcType: "cloud_account", DstID: "ec2-1", DstType: "ec2_instance", EdgeType: "owns"},
	)
	return assets, edges, sigs
}

// errorClass is how a caller sees a query error.
func errorClass(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrReadOnly):
		return "read-only"
	case errors.Is(err, explore.ErrInvalidQuery):
		return "rejected"
	case errors.Is(err, explore.ErrQueryTimeout):
		return "timeout"
	case errors.Is(err, ErrResultLimit):
		return "result-limit"
	}
	return "failed"
}

// openRegressionEngine opens a native engine and loads a graph into it.
func openRegressionEngine(t testing.TB, assets []asset.Asset, edges []asset.Edge, sigs map[string]NodeSignals) GraphEngine {
	t.Helper()
	eng, err := openNative(1024, 0)
	require.NoError(t, err)
	t.Cleanup(eng.Close)
	loadEngine(t, eng, assets, edges, sigs)
	return eng
}
