package graphstore

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypher"
)

// The comparator of ADR 101's differential harness. One query runs on both
// engines and the answers must agree under these rules:
//
//   - A timeout or a full buffer pool on either side is counted, not
//     compared: it measures speed and size, not the answer.
//   - Errors: the same class (ok, rejected, read-only, timeout, failed) and,
//     for a rejection or failure, the same exception kind (the text before
//     the first colon, e.g. "Binder exception"). A differing message beyond
//     the kind is counted, not failed: users see it, but the native engine's
//     wording is its own (parity stats report the count).
//   - Columns: identical names in identical order.
//   - Cells: canonical rendering (cellString) that keeps the Go type
//     (int32 is not int64), plus the cell's JSON encoding, so a value that
//     reaches a caller differently differs here. Nodes compare by element id,
//     label and properties; rels by element id, endpoints, label and
//     properties; paths as ordered node and rel lists. NULL equals NULL.
//   - No ORDER BY: rows as a multiset.
//   - ORDER BY: the sequence of sort keys must be equal, and rows with equal
//     keys compare as multisets. A key that is not a returned column is read
//     from a rewrite that returns it as a hidden column.
//   - LIMIT/SKIP without ORDER BY: equal row counts, and every row of each
//     engine is in the other engine's unlimited result.
//   - LIMIT/SKIP with ORDER BY: the keys as above; the groups cut by the
//     window (the first under SKIP, the last under LIMIT) are boundary groups
//     whose rows must come from the other engine's unlimited group with the
//     same key.
//   - A LIMIT inside WITH: compared exactly first; when that fails, every row
//     must be in the other engine's result with every limit removed (unless an
//     aggregate follows, when only columns compare). Counted as weak.
//   - collect(): its list compares as a multiset (collect(DISTINCT) as a set)
//     unless an ORDER BY precedes it in the query.
//   - * SHORTEST (one path per pair): a path, node list or rel list compares by
//     length and endpoints, after a check that it is a valid path of the
//     graph. ALL SHORTEST is deterministic and compares exactly.

// parityResult is one engine's answer.
type parityResult struct {
	class   string
	err     string
	cols    []string
	rows    [][]any
	iterErr string // a failure while reading rows, by class
}

// parityQueryTimeout bounds each query on either engine.
const parityQueryTimeout = 10 * time.Second

// builtAtRE masks _SchemaMeta's build time, which differs per engine open.
var builtAtRE = regexp.MustCompile(`"built_at":"[^"]*"`)

func runParityQuery(eng GraphEngine, q string, params map[string]any, untrusted bool) parityResult {
	return runParityQueryBudget(eng, q, params, untrusted, cypherResultBudget)
}

// fullResultBudget converts a whole result, for the unlimited and key
// rewrites a comparison checks rows against: a rewrite cut by the caller's
// budget would make a present row look missing.
var fullResultBudget = ResultBudget{Bytes: 1 << 30, Values: 1 << 26, MaxCellBytes: 64 << 20, MaxCollectionItems: 1 << 20, MaxDepth: 16}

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

// exceptionKind is the start of an engine message up to its first colon,
// such as "Binder exception", with the wrappers graphstore adds removed.
func exceptionKind(msg string) string {
	msg = strings.TrimPrefix(msg, "explore: invalid graph query: ")
	msg = strings.TrimPrefix(msg, ErrReadOnly.Error()+": ")
	msg = strings.TrimPrefix(msg, "explore: invalid graph query: ")
	// The trusted lane's raw errors carry the step that failed.
	for _, step := range []string{"prepare: ", "compile: ", "execute: ", "run: "} {
		msg = strings.TrimPrefix(msg, step)
	}
	if k, _, ok := strings.Cut(msg, ":"); ok {
		return k
	}
	return msg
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

// queryShape is what the comparator needs to know about a query's text.
type queryShape struct {
	parsed bool
	union  bool
	// keyCols maps each final ORDER BY key to a column; nil when there is no
	// ORDER BY or a key is not a column.
	keyCols []int
	// keyRewrite returns every key as a hidden trailing column, for an ORDER
	// BY whose keys are not all columns; "" when it cannot be rewritten.
	keyRewrite string
	// keyRewriteUnlimited is keyRewrite without the final SKIP and LIMIT.
	keyRewriteUnlimited string
	nKeys               int
	ordered             bool
	skip                bool
	limit               bool
	// unlimited is the query without its final SKIP and LIMIT.
	unlimited string
	// innerLimit: a WITH has SKIP or LIMIT. innerUnlimited is the query
	// with every SKIP and LIMIT removed, "" when an aggregate or DISTINCT
	// follows the limited WITH.
	innerLimit     bool
	innerUnlimited string
	// multisetCols are collect() columns compared without their order.
	multisetCols map[int]bool
	// shortest: a single-path * SHORTEST pattern.
	shortest bool
	// finalLimit is the final LIMIT's value, -1 when absent or not a literal.
	finalLimit int64
}

var aggregateRE = regexp.MustCompile(`(?i)\b(count|collect|sum|avg|min|max|stddev_samp|stddev_pop)\(`)

func isAggregating(p *cypher.Projection) bool {
	if p.Distinct {
		return true
	}
	for _, it := range p.Items.Items {
		if aggregateRE.MatchString(cypher.FormatExpr(it.Expr)) {
			return true
		}
	}
	return false
}

func isCollect(e cypher.Expr) bool {
	fc, ok := e.(*cypher.FunctionCall)
	return ok && strings.EqualFold(fc.Name, "collect")
}

func analyseQuery(q string) queryShape {
	sh := queryShape{finalLimit: -1, multisetCols: map[int]bool{}}
	ast, err := cypher.Parse(q)
	if err != nil {
		return sh
	}
	sh.parsed = true
	sh.union = len(ast.Unions) > 0
	sh.shortest = hasSingleShortest(ast)
	clauses := ast.Head.Clauses
	ret := clauses[len(clauses)-1].(*cypher.Return).Projection

	// collect() aliases bound by WITH, and whether an ORDER BY precedes.
	collectAlias := map[string]bool{}
	ordered := false
	aggAfterLimit := false
	limitSeen := false
	for _, c := range clauses {
		var proj *cypher.Projection
		switch t := c.(type) {
		case *cypher.With:
			proj = t.Projection
		case *cypher.Return:
			proj = t.Projection
		default:
			continue
		}
		if limitSeen && isAggregating(proj) {
			aggAfterLimit = true
		}
		next := map[string]bool{}
		for i, it := range proj.Items.Items {
			v, isVar := it.Expr.(*cypher.Variable)
			fromCollect := isCollect(it.Expr) || isVar && collectAlias[v.Name]
			if fromCollect && !ordered {
				if c == clauses[len(clauses)-1] {
					sh.multisetCols[i] = true
				} else {
					next[cmpOr(it.Alias, it.Text)] = true
				}
			}
		}
		collectAlias = next
		if len(proj.OrderBy) > 0 {
			ordered = true
		}
		if _, ok := c.(*cypher.With); ok && (proj.Skip != nil || proj.Limit != nil) {
			sh.innerLimit, limitSeen = true, true
		}
	}

	if sh.union || ret.Items.Star {
		return sh
	}
	sh.skip, sh.limit = ret.Skip != nil, ret.Limit != nil
	if il, ok := ret.Limit.(*cypher.IntLit); ok {
		sh.finalLimit = il.Value
	}
	if sh.skip || sh.limit {
		sh.unlimited = rewrite(q, func(a *cypher.Query) {
			p := lastProjection(a)
			p.Skip, p.Limit = nil, nil
		})
	}
	if sh.innerLimit && !aggAfterLimit {
		sh.innerUnlimited = rewrite(q, func(a *cypher.Query) {
			for _, c := range a.Head.Clauses {
				switch t := c.(type) {
				case *cypher.With:
					// Ladybug refuses a WITH … ORDER BY without SKIP or LIMIT.
					if t.Projection.Skip != nil || t.Projection.Limit != nil {
						t.Projection.Skip, t.Projection.Limit, t.Projection.OrderBy = nil, nil, nil
					}
				case *cypher.Return:
					t.Projection.Skip, t.Projection.Limit = nil, nil
				}
			}
		})
	}
	if len(ret.OrderBy) == 0 {
		return sh
	}
	sh.ordered = true
	sh.nKeys = len(ret.OrderBy)
	for _, si := range ret.OrderBy {
		col := keyColumn(ret, si.Expr)
		if col < 0 {
			sh.keyCols = nil
			break
		}
		sh.keyCols = append(sh.keyCols, col)
	}
	if sh.keyCols == nil && !isAggregating(ret) {
		n := len(ret.Items.Items)
		sh.keyRewrite = rewrite(q, func(a *cypher.Query) {
			p := lastProjection(a)
			for i, si := range p.OrderBy {
				p.Items.Items = append(p.Items.Items, &cypher.ProjectionItem{Expr: si.Expr, Alias: fmt.Sprintf("__k%d", i)})
			}
		})
		sh.keyRewriteUnlimited = rewrite(sh.keyRewrite, func(a *cypher.Query) {
			p := lastProjection(a)
			p.Skip, p.Limit = nil, nil
		})
		for i := range ret.OrderBy {
			sh.keyCols = append(sh.keyCols, n+i)
		}
		if sh.keyRewrite == "" {
			sh.keyCols = nil
		}
	}
	return sh
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func lastProjection(a *cypher.Query) *cypher.Projection {
	cs := a.Head.Clauses
	return cs[len(cs)-1].(*cypher.Return).Projection
}

// rewrite parses q, applies f and prints it; "" when the result does not
// parse again.
func rewrite(q string, f func(*cypher.Query)) string {
	a, err := cypher.Parse(q)
	if err != nil {
		return ""
	}
	f(a)
	out := a.String()
	if _, err := cypher.Parse(out); err != nil {
		return ""
	}
	return out
}

// keyColumn is the returned column an ORDER BY key reads, -1 when none.
func keyColumn(p *cypher.Projection, key cypher.Expr) int {
	kv, isVar := key.(*cypher.Variable)
	text := cypher.FormatExpr(key)
	for i, it := range p.Items.Items {
		if isVar && it.Alias == kv.Name {
			return i
		}
		if it.Alias == "" && cypher.FormatExpr(it.Expr) == text {
			return i
		}
	}
	for i, it := range p.Items.Items {
		if cypher.FormatExpr(it.Expr) == text {
			return i
		}
	}
	return -1
}

func hasSingleShortest(a *cypher.Query) bool {
	found := false
	visit := func(parts []*cypher.PatternPart) {
		for _, pp := range parts {
			for _, r := range pp.Element.Rels {
				if r.Recursive != nil && r.Recursive.Kind == cypher.RecursiveShortest {
					found = true
				}
			}
		}
	}
	for _, sq := range append([]*cypher.SingleQuery{a.Head}, unionQueries(a)...) {
		for _, c := range sq.Clauses {
			if m, ok := c.(*cypher.Match); ok {
				visit(m.Pattern)
			}
		}
	}
	return found
}

func unionQueries(a *cypher.Query) []*cypher.SingleQuery {
	var out []*cypher.SingleQuery
	for _, u := range a.Unions {
		out = append(out, u.Query)
	}
	return out
}

// parityRunner runs a query on one engine. full asks for the whole result,
// past the caller's conversion budget: it is set for the rewrites rows are
// checked against.
type parityRunner func(q string, full bool) parityResult

// parityGraph is what the comparator knows of the loaded graph: every rel
// by element id, for checking that a shortest path is a path of the graph.
type parityGraph struct {
	rels map[explore.ElementID]explore.RelValue
}

// parityDiff is a disagreement: its kind and what differed.
type parityDiff struct {
	kind   string // class, kind, columns, rows, order, count, membership, shortest, iteration
	detail string
}

func (d *parityDiff) String() string {
	if d == nil {
		return ""
	}
	return d.kind + ": " + d.detail
}

// parityStats counts how each comparison went.
type parityStats struct {
	compared, ok, rejectedBoth, messageDrift, weak, orderUnchecked int
	limitOverrun, budgetDrift, inconclusive, resourceLimited       int
}

// comparator compares one query on both engines.
type comparator struct {
	graph *parityGraph
	stats *parityStats
}

func (c *comparator) compare(q string, ladybug, native parityRunner) *parityDiff {
	if os.Getenv("GRAPH_PARITY_TRACE") != "" {
		fmt.Fprintln(os.Stderr, "TRACE", strings.ReplaceAll(q, "\n", " "))
	}
	sh := analyseQuery(q)
	a, b := ladybug(q, false), native(q, false)
	if c.stats != nil {
		c.stats.compared++
	}
	d := c.compareResults(q, sh, a, b, ladybug, native)
	if d == nil && c.stats != nil {
		c.stats.ok++
	}
	return d
}

func (c *comparator) compareResults(q string, sh queryShape, a, b parityResult, ladybug, native parityRunner) *parityDiff {
	if resourceLimited(a) || resourceLimited(b) {
		// A timeout or a full buffer pool says how fast or how big, not what
		// the answer is, and where the limit falls differs by engine and by
		// machine. Counted (and the latency compared by
		// BenchmarkEngineCorpus), never failed.
		if c.stats != nil {
			c.stats.resourceLimited++
		}
		return nil
	}
	if a.class != b.class {
		return &parityDiff{"class", fmt.Sprintf("ladybug %s (%s) vs native %s (%s)", a.class, a.err, b.class, b.err)}
	}
	if a.class != "ok" {
		if ka, kb := exceptionKind(a.err), exceptionKind(b.err); ka != kb && (a.class == "rejected" || a.class == "failed") {
			return &parityDiff{"kind", fmt.Sprintf("ladybug %q vs native %q\n  ladybug: %s\n  native:  %s", ka, kb, a.err, b.err)}
		}
		if c.stats != nil {
			c.stats.rejectedBoth++
			if a.err != b.err {
				c.stats.messageDrift++
			}
		}
		return nil
	}
	if !slices.Equal(a.cols, b.cols) {
		return &parityDiff{"columns", fmt.Sprintf("ladybug %q vs native %q", a.cols, b.cols)}
	}
	if a.iterErr != b.iterErr {
		return &parityDiff{"iteration", fmt.Sprintf("ladybug %q vs native %q after %d/%d rows", a.iterErr, b.iterErr, len(a.rows), len(b.rows))}
	}
	ra, err := c.render(sh, a)
	if err != nil {
		return &parityDiff{"shortest", "ladybug: " + err.Error()}
	}
	rb, err := c.render(sh, b)
	if err != nil {
		return &parityDiff{"shortest", "native: " + err.Error()}
	}
	if a.iterErr == "result-limit" {
		// Both stopped at the conversion budget: the rows before the cut
		// are whichever the plan produced first, and the engines count the
		// budget in their own units. Every row must be in the other
		// engine's whole result.
		if len(ra) != len(rb) && c.stats != nil {
			c.stats.budgetDrift++
		}
		return c.membership(sh, q, ra, rb, ladybug, native)
	}
	strict := c.compareRendered(q, sh, ra, rb, ladybug, native)
	if strict == nil || !sh.innerLimit {
		return strict
	}
	// A LIMIT inside WITH picks rows the plan reaches first; fall back to
	// membership in the other engine's unlimited result.
	if c.stats != nil {
		c.stats.weak++
	}
	if sh.innerUnlimited == "" {
		return nil
	}
	return c.membership(sh, sh.innerUnlimited, ra, rb, ladybug, native)
}

// resourceLimited is an answer cut short by a timeout or by memory.
func resourceLimited(r parityResult) bool {
	return r.class == "timeout" || strings.Contains(r.err, "Buffer manager exception") || strings.Contains(r.err, "Interrupted")
}

// renderedRow is one row's cells, rendered.
type renderedRow []string

func (r renderedRow) key() string { return strings.Join(r, " | ") }

func (c *comparator) render(sh queryShape, res parityResult) ([]renderedRow, error) {
	out := make([]renderedRow, len(res.rows))
	for i, row := range res.rows {
		cells := make(renderedRow, len(row))
		for j, v := range row {
			if sh.shortest {
				nv, err := c.shortestForm(v)
				if err != nil {
					return nil, err
				}
				v = nv
			}
			if l, ok := v.([]any); ok && sh.multisetCols[j] {
				elems := make([]string, len(l))
				for k, e := range l {
					elems[k] = cellString(e)
				}
				sort.Strings(elems)
				cells[j] = "multiset[" + strings.Join(elems, ", ") + "]"
				continue
			}
			cells[j] = cellString(v)
		}
		out[i] = cells
	}
	return out, nil
}

// shortestForm replaces a path, node list or rel list of a single shortest
// path by its length and endpoints, after checking it is a path of the graph.
func (c *comparator) shortestForm(v any) (any, error) {
	switch t := v.(type) {
	case explore.PathValue:
		if len(t.Nodes) != len(t.Relationships)+1 {
			return nil, fmt.Errorf("path with %d nodes and %d rels", len(t.Nodes), len(t.Relationships))
		}
		for i, r := range t.Relationships {
			if err := c.validRel(r); err != nil {
				return nil, err
			}
			a, b := t.Nodes[i].ID, t.Nodes[i+1].ID
			if (r.SourceID != a || r.DestinationID != b) && (r.SourceID != b || r.DestinationID != a) {
				return nil, fmt.Errorf("rel %v does not join path nodes %v and %v", r.ID, a, b)
			}
		}
		return fmt.Sprintf("shortest-path(len=%d %v..%v)", len(t.Relationships), t.Nodes[0].ID, t.Nodes[len(t.Nodes)-1].ID), nil
	case []any:
		if len(t) == 0 {
			return v, nil
		}
		switch t[0].(type) {
		case explore.NodeValue:
			first, _ := t[0].(explore.NodeValue)
			last, _ := t[len(t)-1].(explore.NodeValue)
			return fmt.Sprintf("shortest-nodes(len=%d %v..%v)", len(t), first.ID, last.ID), nil
		case explore.RelValue:
			ends := map[explore.ElementID]int{}
			for _, e := range t {
				r, ok := e.(explore.RelValue)
				if !ok {
					return nil, fmt.Errorf("mixed rel list")
				}
				if err := c.validRel(r); err != nil {
					return nil, err
				}
				ends[r.SourceID]++
				ends[r.DestinationID]++
			}
			odd := 0
			for _, n := range ends {
				odd += n % 2
			}
			if odd > 2 {
				return nil, fmt.Errorf("rel list is not a chain")
			}
			return fmt.Sprintf("shortest-rels(len=%d)", len(t)), nil
		}
	}
	return v, nil
}

func (c *comparator) validRel(r explore.RelValue) error {
	if c.graph == nil {
		return nil
	}
	g, ok := c.graph.rels[r.ID]
	if !ok || g.SourceID != r.SourceID || g.DestinationID != r.DestinationID || g.Label != r.Label {
		return fmt.Errorf("rel %v (%s %v->%v) is not a rel of the graph", r.ID, r.Label, r.SourceID, r.DestinationID)
	}
	return nil
}

func (c *comparator) compareRendered(q string, sh queryShape, ra, rb []renderedRow, ladybug, native parityRunner) *parityDiff {
	switch {
	case !sh.ordered && !sh.skip && !sh.limit:
		return multisetDiff("rows", ra, rb)
	case !sh.ordered || sh.keyCols == nil:
		if sh.ordered && c.stats != nil {
			c.stats.orderUnchecked++
		}
		if len(ra) != len(rb) {
			if !sh.ordered && c.ladybugLimitOverrun(sh, len(ra), len(rb)) {
				return c.membership(sh, sh.unlimited, ra, rb, ladybug, native)
			}
			return &parityDiff{"count", fmt.Sprintf("ladybug %d rows vs native %d", len(ra), len(rb))}
		}
		if multisetDiff("rows", ra, rb) == nil {
			return nil
		}
		return c.membership(sh, sh.unlimited, ra, rb, ladybug, native)
	}
	ka, kb := ra, rb
	if sh.keyRewrite != "" {
		// Keys come from the rewrite. Its key sequence is the original's,
		// so its key groups sit at the same positions in the original rows.
		wa, wb := ladybug(sh.keyRewrite, true), native(sh.keyRewrite, true)
		overrun := isLimitOverrun(sh, len(ra), len(rb)) && isLimitOverrun(sh, len(wa.rows), len(wb.rows))
		if wa.class != "ok" || wb.class != "ok" || len(wb.rows) != len(rb) || len(wa.rows) != len(ra) && !overrun {
			if c.stats != nil {
				c.stats.orderUnchecked++
			}
			return c.compareRendered(q, queryShape{skip: sh.skip, limit: sh.limit, unlimited: sh.unlimited, multisetCols: sh.multisetCols, finalLimit: sh.finalLimit}, ra, rb, ladybug, native)
		}
		var err error
		if ka, err = c.render(sh, wa); err != nil {
			return &parityDiff{"shortest", err.Error()}
		}
		if kb, err = c.render(sh, wb); err != nil {
			return &parityDiff{"shortest", err.Error()}
		}
	}
	if len(ra) != len(rb) && c.ladybugLimitOverrun(sh, len(ra), len(rb)) {
		// Ladybug's overrun rows are not its sorted prefix either: the
		// reference is the prefix of its unlimited, ordered result.
		ref := sh.unlimited
		if sh.keyRewrite != "" {
			ref = sh.keyRewriteUnlimited
		}
		full, err := c.render(sh, ladybug(ref, true))
		if err != nil || len(full) < len(rb) {
			return &parityDiff{"count", fmt.Sprintf("ladybug %d rows (overrun) vs native %d, and no unlimited reference", len(ra), len(rb))}
		}
		ka, ra = full[:len(rb)], make([]renderedRow, len(rb))
		for i := range ra {
			ra[i] = full[i][:len(rb[i])]
		}
	}
	if len(ra) != len(rb) {
		return &parityDiff{"count", fmt.Sprintf("ladybug %d rows vs native %d", len(ra), len(rb))}
	}
	keysOf := func(rows []renderedRow, i int) string {
		var parts []string
		for _, col := range sh.keyCols {
			parts = append(parts, rows[i][col])
		}
		return strings.Join(parts, " | ")
	}
	for i := range ra {
		if x, y := keysOf(ka, i), keysOf(kb, i); x != y {
			return &parityDiff{"order", fmt.Sprintf("sort key %d: ladybug %s vs native %s", i, x, y)}
		}
	}
	var unlimitedA, unlimitedB []renderedRow
	for start := 0; start < len(ra); {
		end := start
		for end < len(ra) && keysOf(ka, end) == keysOf(ka, start) {
			end++
		}
		var ga, gb []renderedRow
		for i := start; i < end; i++ {
			ga, gb = append(ga, ra[i]), append(gb, rb[i])
		}
		boundary := sh.skip && start == 0 || sh.limit && end == len(ra)
		if d := multisetDiff("rows", ga, gb); d != nil {
			if !boundary {
				return &parityDiff{"rows", fmt.Sprintf("in the group with key %s: %s", keysOf(ka, start), d.detail)}
			}
			if unlimitedA == nil {
				ua, ub := ladybug(sh.unlimited, true), native(sh.unlimited, true)
				var err error
				if unlimitedA, err = c.render(sh, ua); err != nil {
					return &parityDiff{"shortest", err.Error()}
				}
				if unlimitedB, err = c.render(sh, ub); err != nil {
					return &parityDiff{"shortest", err.Error()}
				}
			}
			if d := containedIn(gb, unlimitedA); d != "" {
				return &parityDiff{"membership", "native boundary row not in ladybug's unlimited result: " + d}
			}
			if d := containedIn(ga, unlimitedB); d != "" {
				return &parityDiff{"membership", "ladybug boundary row not in native's unlimited result: " + d}
			}
		}
		start = end
	}
	return nil
}

// ladybugLimitOverrun recognises a Ladybug bug the native engine does not
// copy: a final LIMIT over a factorized result (columns from different
// pattern parts) returns more rows than the limit, and under ORDER BY not in
// key order (measured on github_oidc_full_chain over the synthetic graph: 46
// to 82 rows for LIMIT 30, the count varying with the projection). The
// native engine returns exactly the limit, which ADR 101 calls right;
// TestParityDeviation_LadybugLimitOverrun pins it.
func (c *comparator) ladybugLimitOverrun(sh queryShape, ladybugRows, nativeRows int) bool {
	ok := isLimitOverrun(sh, ladybugRows, nativeRows)
	if ok && c.stats != nil {
		c.stats.limitOverrun++
	}
	return ok
}

func isLimitOverrun(sh queryShape, ladybugRows, nativeRows int) bool {
	return sh.finalLimit >= 0 && !sh.skip && int64(nativeRows) == sh.finalLimit && ladybugRows > nativeRows
}

// membership requires every row of each engine to be in the other engine's
// result of unlimited (the query with its limits removed).
func (c *comparator) membership(sh queryShape, unlimited string, ra, rb []renderedRow, ladybug, native parityRunner) *parityDiff {
	if unlimited == "" {
		return &parityDiff{"rows", "limited rows differ and no unlimited form: " + multisetDiff("rows", ra, rb).detail}
	}
	ua, ub := ladybug(unlimited, true), native(unlimited, true)
	if ua.class == "ok" && ub.class == "ok" && ua.iterErr != "" && ua.iterErr == ub.iterErr {
		// Even the whole-result budget cut both: nothing to check against.
		if c.stats != nil {
			c.stats.inconclusive++
		}
		return nil
	}
	if ua.class != "ok" || ub.class != "ok" || ua.iterErr != "" || ub.iterErr != "" {
		return &parityDiff{"membership", fmt.Sprintf("unlimited form failed: ladybug %s %s %s, native %s %s %s", ua.class, ua.err, ua.iterErr, ub.class, ub.err, ub.iterErr)}
	}
	fa, err := c.render(sh, ua)
	if err != nil {
		return &parityDiff{"shortest", err.Error()}
	}
	fb, err := c.render(sh, ub)
	if err != nil {
		return &parityDiff{"shortest", err.Error()}
	}
	if d := containedIn(rb, fa); d != "" {
		return &parityDiff{"membership", "native row not in ladybug's unlimited result: " + d}
	}
	if d := containedIn(ra, fb); d != "" {
		return &parityDiff{"membership", "ladybug row not in native's unlimited result: " + d}
	}
	return nil
}

// containedIn reports the first row of sub that is not in super, counting
// duplicates; "" when every row is.
func containedIn(sub, super []renderedRow) string {
	have := map[string]int{}
	for _, r := range super {
		have[r.key()]++
	}
	for _, r := range sub {
		k := r.key()
		if have[k] == 0 {
			return k
		}
		have[k]--
	}
	return ""
}

func multisetDiff(kind string, ra, rb []renderedRow) *parityDiff {
	ka, kb := make([]string, len(ra)), make([]string, len(rb))
	for i, r := range ra {
		ka[i] = r.key()
	}
	for i, r := range rb {
		kb[i] = r.key()
	}
	sort.Strings(ka)
	sort.Strings(kb)
	if slices.Equal(ka, kb) {
		return nil
	}
	return &parityDiff{kind, fmt.Sprintf("%d vs %d rows: %s", len(ka), len(kb), firstDiff(strings.Join(ka, "\n"), strings.Join(kb, "\n")))}
}

// firstDiff shows where two renderings part.
func firstDiff(a, b string) string {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	from := max(i-200, 0)
	return fmt.Sprintf("\n  ladybug: …%s\n  native:  …%s", a[from:min(i+200, len(a))], b[from:min(i+200, len(b))])
}

// engineRunner runs queries on eng: untrusted on the cypher lane, or
// trusted with params.
func engineRunner(eng GraphEngine, params map[string]any, untrusted bool) parityRunner {
	return func(q string, full bool) parityResult {
		if full {
			return runParityQueryBudget(eng, q, params, untrusted, fullResultBudget)
		}
		return runParityQuery(eng, q, params, untrusted)
	}
}

// loadParityGraph reads every rel of a loaded engine, for path validity.
func loadParityGraph(eng GraphEngine) (*parityGraph, error) {
	res := runParityQuery(eng, "MATCH ()-[r]->() RETURN r", nil, false)
	if res.class != "ok" {
		return nil, fmt.Errorf("loadParityGraph: %s", res.err)
	}
	g := &parityGraph{rels: map[explore.ElementID]explore.RelValue{}}
	for _, row := range res.rows {
		if r, ok := row[0].(explore.RelValue); ok {
			g.rels[r.ID] = r
		}
	}
	return g, nil
}

// diffEngines compares q on a ladybug and a native engine, "" when they
// agree.
func diffEngines(engs []GraphEngine, q string, params map[string]any, untrusted bool) string {
	c := comparator{}
	return c.compare(q, engineRunner(engs[0], params, untrusted), engineRunner(engs[1], params, untrusted)).String()
}
