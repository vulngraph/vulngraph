package graphnative

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// namedChain is MATCH over hops named rels between named nodes, each node
// filtered in WHERE, so every anchor has conjuncts to place.
func namedChain(hops int) string {
	var b strings.Builder
	b.WriteString("MATCH (n0)")
	for i := 1; i <= hops; i++ {
		fmt.Fprintf(&b, "-[r%d]->(n%d)", i, i)
	}
	b.WriteString(" WHERE n0.id <> ''")
	for i := 1; i <= hops; i++ {
		fmt.Fprintf(&b, " AND n%d.id <> n%d.id", i, i-1)
	}
	b.WriteString(" RETURN n0.id")
	return b.String()
}

// refuseBound is how long refusing an oversized query may take. The quadratic
// work the caps prevent took seconds to minutes, and the allocation bounds
// pin it exactly; a wall-clock bound much tighter than this measures the CI
// runner's load, not the parser (50 ms failed on shared runners at 57-63 ms).
const refuseBound = 500 * time.Millisecond

// compileCost compiles q and returns its wall time, the bytes it allocated
// and its error.
func compileCost(t *testing.T, cat *Catalog, q string) (time.Duration, uint64, error) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	_, err := Compile(context.Background(), cat, q, Options{})
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	return took, after.TotalAlloc - before.TotalAlloc, err
}

func requireRejected(t *testing.T, err error, msg string) {
	t.Helper()
	var ne *Error
	require.ErrorAs(t, err, &ne)
	assert.Equal(t, ClassRejected, ne.Class)
	assert.True(t, strings.HasPrefix(ne.Message, "Parser exception: "), ne.Message)
	assert.Contains(t, ne.Message, msg)
}

// TestCompile_OversizedQueriesAreRefusedBeforeBinding is the quadratic
// compile a 20k-hop pattern once cost (62 s and 43 GB): each cap refuses its
// query as a rejection, in milliseconds.
func TestCompile_OversizedQueriesAreRefusedBeforeBinding(t *testing.T) {
	cat := testCatalog(t)
	for _, c := range []struct {
		name, q, msg string
		maxAlloc     uint64
	}{
		{"20k hops", namedChain(20_000), "bytes long, over the limit of 65536 bytes", 2 << 20},
		{"9k anonymous hops", "MATCH ()" + strings.Repeat("-->()", 9_000) + " RETURN 1", "more than 256 nodes and relationships", 16 << 20},
		{"60k AST nodes", "UNWIND [1] AS x RETURN x" + strings.Repeat(",x", 30_000), "more than 50000 syntax nodes", 32 << 20},
	} {
		t.Run(c.name, func(t *testing.T) {
			took, alloc, err := compileCost(t, cat, c.q)
			requireRejected(t, err, c.msg)
			assert.Less(t, took, refuseBound*raceSlowdown)
			assert.Less(t, alloc, c.maxAlloc)
		})
	}
}

func TestCompile_LongestLegalPatternIsFast(t *testing.T) {
	cat := testCatalog(t)
	q := namedChain(cypher.MaxPatternElements/2 - 1) // 255 elements, 128 conjuncts
	took, alloc, err := compileCost(t, cat, q)
	require.NoError(t, err)
	assert.Less(t, took, 100*time.Millisecond*raceSlowdown)
	// About 1.2 MiB when compile is linear in the pattern; building every
	// anchor's order up front takes over 5 MiB.
	assert.Less(t, alloc, uint64(3<<20))

	// Its run builds the one order its id anchor needs: c's self-loop,
	// walked 127 times.
	loop := "MATCH (n0:Asset {id: 'c'})" + strings.Repeat("-[:ConnectedViaSG]->(:Asset)", 127) + " RETURN count(*)"
	got := run(t, cat, testGraph(t), loop, nil)
	require.Nil(t, got.err)
	assert.Equal(t, []string{"int64(1)"}, got.rows)
}

// TestAnchorChecksMatchTheOrders keeps the anchor checks chooseAnchor reads
// without building an order equal to the first step of the order built.
func TestAnchorChecksMatchTheOrders(t *testing.T) {
	cat := testCatalog(t)
	for _, q := range []string{
		namedChain(6),
		"MATCH (a:Asset)-[r:ConnectedViaSG]->(b:Asset)<-[:ConnectedViaSG]-(a) WHERE a.score > 1 AND r.via = 'x' AND b.id = a.id RETURN a",
		"MATCH (a {id: 'a'}), (b)-->(c) WHERE b.score = c.score AND c.score > a.score RETURN a",
		"MATCH p = (a:Asset) WHERE a.score > 1 AND length(p) = 0 RETURN a",
		"MATCH p = (a:Asset)-->(b) WHERE length(p) = 1 AND b.id <> '' RETURN a",
		"MATCH (a)-[*1..3]->(b) WITH a, b MATCH (b)-->(c) WHERE c.id = a.id AND c.id <> '' RETURN c",
	} {
		plan, err := Compile(context.Background(), cat, q, Options{})
		require.NoError(t, err, q)
		for _, sp := range plan.branches {
			for _, st := range sp.stages {
				ms, ok := st.(*matchStage)
				if !ok {
					continue
				}
				for _, p := range ms.parts {
					for a := range p.nodes {
						assert.Equal(t, p.order(a).steps[0].checks, p.anchorChecks[a], "%s: part %d anchor %d", q, p.ix, a)
					}
				}
			}
		}
	}
}

// countingCtx counts its Err calls and reports Canceled from call failAt+1
// on (never, when failAt is 0).
type countingCtx struct {
	context.Context
	calls, failAt int
}

func (c *countingCtx) Err() error {
	c.calls++
	if c.failAt > 0 && c.calls > c.failAt {
		return context.Canceled
	}
	return nil
}

func TestCompile_StopsOnceTheContextIsDone(t *testing.T) {
	cat := testCatalog(t)
	var items strings.Builder
	for i := range 2_000 {
		fmt.Fprintf(&items, ", n%d.id AS c%d", i%120, i)
	}
	q := namedChain(120) + items.String()

	parse := &countingCtx{Context: context.Background()}
	_, err := cypher.ParseContext(parse, q)
	require.NoError(t, err)
	compile := &countingCtx{Context: context.Background()}
	_, err = Compile(compile, cat, q, Options{})
	require.NoError(t, err)
	// One check on entry, the parser's, then the binder's and planner's.
	require.Greater(t, compile.calls, 1+parse.calls+1, "the binder reads the context")

	for k := 1; k < compile.calls; k++ {
		_, err := Compile(&countingCtx{Context: context.Background(), failAt: k}, cat, q, Options{})
		var ne *Error
		require.ErrorAs(t, err, &ne, "cancelled after %d checks", k)
		assert.Equal(t, ClassInterrupted, ne.Class)
	}
}

// withStars is a WITH binding vars variables, then stars WITH *s.
func withStars(vars, stars int) string {
	vs := make([]string, vars)
	for i := range vs {
		vs[i] = fmt.Sprintf("1 AS v%d", i)
	}
	return "WITH " + strings.Join(vs, ", ") + " " + strings.Repeat("WITH * ", stars) + "RETURN v0"
}

// WITH * projects every variable in scope, so variables times stars is
// what a plan holds; the slot cap refuses the product before it is built
// (2,700 variables under 4,650 stars once took 6.4 s and 5.4 GB).
func TestCompile_StarExpansionIsCapped(t *testing.T) {
	cat := testCatalog(t)
	q := withStars(2700, 4650)
	require.LessOrEqual(t, len(q), cypher.MaxQueryBytes)
	took, alloc, err := compileCost(t, cat, q)
	var ne *Error
	require.ErrorAs(t, err, &ne)
	assert.Equal(t, ClassRejected, ne.Class)
	assert.Equal(t, tooManySlotsMessage, ne.Message)
	assert.Less(t, alloc, uint64(64<<20))
	// The refusal costs about what the widest plan the cap admits costs to
	// compile (1.5x measured), timed beside it so a loaded machine slows both;
	// without the cap it is 6.4 s, over a thousand times that. A preempted
	// pair is measured again.
	widest := withStars(100, 98)
	var base time.Duration
	for range 3 {
		base, _, err = compileCost(t, cat, widest)
		require.NoError(t, err)
		if took < 20*base {
			break
		}
		took, _, _ = compileCost(t, cat, q)
	}
	assert.Less(t, took, 20*base, "refusing the star query took %s; compiling the widest admitted plan takes %s", took, base)

	// Up to the cap a star query compiles: 100 variables in 99 projections
	// and the returned one; one more star passes the cap.
	plan, err := Compile(context.Background(), cat, withStars(100, 98), Options{})
	require.NoError(t, err)
	assert.Equal(t, 100*99+1, plan.Slots())
	_, err = Compile(context.Background(), cat, withStars(100, 99), Options{})
	require.ErrorAs(t, err, &ne)
	assert.Equal(t, tooManySlotsMessage, ne.Message)
}
