package graphstore

// native_load.go — loading and refreshing the native engine with the
// semantics of the graph engine COPY loader (engine_copy.go), sentinel seed
// (engine_unwind.go) and UNWIND … SET writer (engine_engine.go).

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphmem"
	"github.com/vulngraph/vulngraph/internal/graphnative"
)

var (
	ddlNode = regexp.MustCompile(`(?s)^CREATE NODE TABLE IF NOT EXISTS (\S+?)\((.*)\)$`)
	ddlRel  = regexp.MustCompile(`(?s)^CREATE REL TABLE IF NOT EXISTS (\S+?)\(FROM (\S+) TO ([^,)]+)(.*)\)$`)
)

// parseSchemaDDL reads schemaDDL's tables in creation order: the order that
// fixes the graph engine's table ids, so the native engine's element ids match.
func parseSchemaDDL(ddl string) ([]graphnative.TableDef, error) {
	unquote := func(s string) string { return strings.Trim(strings.TrimSpace(s), "`") }
	var defs []graphnative.TableDef
	for _, stmt := range splitDDL(ddl) {
		stmt = strings.Join(strings.Fields(stmt), " ")
		if m := ddlNode.FindStringSubmatch(stmt); m != nil {
			cols, err := nativeDDLColumns(m[2])
			if err != nil {
				return nil, fmt.Errorf("%s: %w", m[1], err)
			}
			defs = append(defs, graphnative.TableDef{Name: unquote(m[1]), Columns: cols})
			continue
		}
		if m := ddlRel.FindStringSubmatch(stmt); m != nil {
			cols, err := nativeDDLColumns(strings.TrimPrefix(m[4], ","))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", m[1], err)
			}
			defs = append(defs, graphnative.TableDef{Name: unquote(m[1]), Rel: true, From: unquote(m[2]), To: unquote(m[3]), Columns: cols})
			continue
		}
		return nil, fmt.Errorf("unrecognised DDL statement %.60q", stmt)
	}
	return defs, nil
}

func nativeDDLColumns(list string) ([]graphnative.Column, error) {
	var cols []graphnative.Column
	for _, part := range strings.Split(list, ",") {
		part = strings.TrimSpace(part)
		if part == "" || strings.HasPrefix(part, "PRIMARY KEY") {
			continue
		}
		f := strings.Fields(part)
		if len(f) != 2 {
			return nil, fmt.Errorf("column %q", part)
		}
		cols = append(cols, graphnative.Column{Name: f[0], Type: f[1]})
	}
	return cols, nil
}

// nativeLoader is the GraphLoader: rows go straight into a graphmem builder,
// converted as COPY reads the loader's CSV (graphmem.CopyValue).
type nativeLoader struct {
	e         *nativeEngine
	b         *graphmem.Builder
	dataClass map[string]bool // DataClass ids loaded, for the sentinel seed
}

func (l *nativeLoader) NodeRow(label, id string, vals []any) error {
	vs, err := graphmem.CopyValues(vals)
	if err != nil {
		return fmt.Errorf("node %s %q: %w", label, id, err)
	}
	if err := l.b.AddNode(label, vs); err != nil {
		return fmt.Errorf("node %s %q: %w", label, id, err)
	}
	if label == NodeDataClass {
		l.dataClass[id] = true
	}
	return nil
}

// CommitNodes has nothing to flush: the builder holds the rows.
func (l *nativeLoader) CommitNodes() error { return nil }

// SeedSentinels is seedSentinels: two MERGE … SETs and one UNWIND CREATE.
func (l *nativeLoader) SeedSentinels(internetScore, secretScore uint8) error {
	for _, s := range []struct {
		id, name, typ string
		score         uint8
	}{
		{InternetNodeID, "internet", "internet", internetScore},
		{secretWildcardID, "all secrets (wildcard)", secretWildcardType, secretScore},
	} {
		err := l.b.MergeNode(NodeAsset, s.id, map[string]graphmem.Value{
			"name": graphmem.Str(s.name), "type": graphmem.Str(s.typ), "provider": graphmem.Str(""),
			"region": graphmem.Str(""), "account_id": graphmem.Str(""), "score": graphmem.Int(int32(s.score)),
		})
		if err != nil {
			return fmt.Errorf("%s sentinel: %w", s.id, err)
		}
	}
	// The UNWIND CREATE is one statement: in the graph engine a single DataClass id
	// already loaded fails it whole, and no sentinel is created (measured).
	// loadGraph logs the error as a warning and the load goes on.
	for _, id := range dataClassSentinelIDs {
		if l.dataClass[id] {
			return fmt.Errorf("dataclass sentinels: unwindInsert execute batch 0: %w", duplicateKeyError(id))
		}
	}
	for _, id := range dataClassSentinelIDs {
		if err := l.b.AddNode(NodeDataClass, []graphmem.Value{graphmem.Str(id), graphmem.Str(id[len("dataclass:"):])}); err != nil {
			return fmt.Errorf("dataclass sentinels: %w", err)
		}
		l.dataClass[id] = true
	}
	return nil
}

func (l *nativeLoader) RelRow(relTable, src, dst string, props []any) error {
	vs, err := graphmem.CopyValues(props)
	if err != nil {
		return fmt.Errorf("rel %s: %w", relTable, err)
	}
	if err := l.b.AddRel(relTable, src, dst, vs); err != nil {
		return fmt.Errorf("rel %s: %w", relTable, err)
	}
	return nil
}

// Finish publishes the graph and counts the node tables countNodeTables
// counts.
func (l *nativeLoader) Finish() (map[string]int64, error) {
	snap, err := l.b.Build()
	if err != nil {
		return nil, fmt.Errorf("build: %w", err)
	}
	if _, err := l.e.store.Publish(snap); err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}
	counts := make(map[string]int64, len(nodeUnwindQ))
	for label := range nodeUnwindQ {
		id, ok := graphmem.LabelByName(label)
		if !ok {
			return nil, fmt.Errorf("countNodeTables %s: not a graphmem label", label)
		}
		counts[label] = int64(snap.NodeCount(id))
	}
	return counts, nil
}

func (l *nativeLoader) Close() {}

// duplicateKeyError is the graph engine's message for a CREATE that repeats a
// primary key, word for word, so the logged warning reads the same.
type duplicateKeyError string

func (e duplicateKeyError) Error() string {
	return "Runtime exception: Found duplicated primary key value " + string(e) +
		", which violates the uniqueness constraint of the primary key column."
}

// nativeWriter is the NodeColumnWriter: one generation per call, with
// UNWIND … SET's semantics (a row with no node is skipped; a value is
// stored as given, ” included).
type nativeWriter struct{ e *nativeEngine }

func (w nativeWriter) SetNodeColumns(label string, cols []string, rows []map[string]any) error {
	batch := graphmem.UpdateBatch{Label: label, Cols: cols, Rows: make([]graphmem.NodeUpdate, 0, len(rows))}
	for _, r := range rows {
		id, ok := r["id"].(string)
		if !ok {
			// A row without a string id cannot be applied; skipping it would
			// leave the node's columns stale and read as refreshed.
			return fmt.Errorf("SetNodeColumns %s: row id %v is %T, not a string", label, r["id"], r["id"])
		}
		u := graphmem.NodeUpdate{ID: id, Values: make([]graphmem.Value, len(cols))}
		for i, c := range cols {
			v, err := paramColumnValue(r[c])
			if err != nil {
				return fmt.Errorf("SetNodeColumns %s.%s: %w", label, c, err)
			}
			u.Values[i] = v
		}
		batch.Rows = append(batch.Rows, u)
	}
	if _, err := w.e.store.ApplyUpdates([]graphmem.UpdateBatch{batch}); err != nil {
		return fmt.Errorf("SetNodeColumns %s: %w", label, err)
	}
	return nil
}

func (w nativeWriter) Close() {}

// paramColumnValue is a Cypher parameter as SET stores it in an INT32,
// DOUBLE or STRING column.
func paramColumnValue(v any) (graphmem.Value, error) {
	switch n := v.(type) {
	case nil:
		return graphmem.Null(), nil
	case string:
		return graphmem.Str(n), nil
	case float64:
		return graphmem.Float(n), nil
	case bool:
		if n {
			return graphmem.Int(1), nil
		}
		return graphmem.Int(0), nil
	case int32:
		return graphmem.Int(n), nil
	case uint8:
		return graphmem.Int(int32(n)), nil
	case int:
		return int32Value(int64(n))
	case int64:
		return int32Value(n)
	}
	return graphmem.Value{}, fmt.Errorf("unsupported value %T", v)
}

func int32Value(n int64) (graphmem.Value, error) {
	if n < math.MinInt32 || n > math.MaxInt32 {
		return graphmem.Value{}, fmt.Errorf("%d overflows INT32", n)
	}
	return graphmem.Int(int32(n)), nil
}
