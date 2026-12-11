package graphnative

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// testPool is small so a query that would build without bound fails in
// milliseconds; boundedAlloc is what such a query may allocate on it.
const (
	testPool     = 64 << 20
	boundedAlloc = testPool * 3 / 2
)

// runPooled compiles and runs q on a pool of testPool bytes and returns the
// bytes it allocated, what the pool still holds once its rows are closed,
// and its error.
func runPooled(t *testing.T, q string, deadline time.Duration) (alloc uint64, held int64, err error) {
	t.Helper()
	cat, snap := testCatalog(t), testGraph(t)
	pool := NewMemPool(testPool)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	p, err := Compile(context.Background(), cat, q, Options{})
	if err == nil {
		var rows *Rows
		rows, err = p.Run(context.Background(), snap, nil, RunOptions{Deadline: time.Now().Add(deadline), Pool: pool})
		if rows != nil {
			rows.Close()
		}
	}
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, pool.Used(), err
}

// assertAllocBounded checks that a run allocated about its pool at most.
// The race detector's runtime allocates beside the query (sync.Pool drops
// its items), so the check is the non-race build's.
func assertAllocBounded(t *testing.T, alloc uint64) {
	t.Helper()
	t.Logf("allocated %.2f× the pool", float64(alloc)/testPool)
	if raceSlowdown == 1 {
		assert.Less(t, alloc, uint64(boundedAlloc), "allocated %d MB on a %d MB pool", alloc>>20, testPool>>20)
	}
}

func errClass(t *testing.T, err error) Class {
	t.Helper()
	var ne *Error
	require.True(t, errors.As(err, &ne), "%v", err)
	return ne.Class
}

// Every value a query builds is charged at its actual size, cumulatively:
// a query that would build far past its pool fails with the buffer-pool
// error, having allocated about the pool, and leaves nothing held.
func TestPoolBoundsBuiltValues(t *testing.T) {
	for _, q := range []string{
		// string and list + doubling to 1 TB and 16 TB
		"RETURN size(list_reduce(list_transform(range(1,40), x -> 'a'), (acc, x) -> acc + acc)) AS s",
		"RETURN size(list_reduce(list_transform(range(1,40), x -> [1]), (acc, x) -> acc + acc)) AS s",
		// 640 MB in a lambda's list, a result, a collect, a sort and a max
		"RETURN size(list_transform(range(1,40), x -> repeat('a', 16000000))) AS s",
		"UNWIND range(1,40) AS x RETURN repeat('a', 16000000) AS s",
		"UNWIND range(1,40) AS x RETURN size(collect(repeat('a', 16000000))) AS s",
		"UNWIND range(1,40) AS x WITH x, repeat('a', 16000000) AS s ORDER BY x LIMIT 40 RETURN size(s)",
		"UNWIND range(1,40) AS x RETURN x, max(repeat('a', 16000000)) AS s",
		"UNWIND range(1,40) AS x RETURN DISTINCT x, repeat('a', 16000000) AS s",
		// functions whose result outgrows their arguments
		"RETURN size(list_transform(range(1,60), x -> lpad('a', 15000000, 'b'))) AS s",
		"RETURN size(list_transform(range(1,60), x -> concat(repeat('a', 8000000), repeat('b', 8000000)))) AS s",
		"RETURN size(regexp_replace(repeat('a', 1000000), 'a', repeat('b', 1000), 'g')) AS s",
		"RETURN size(replace(repeat('a', 1000000), 'a', repeat('b', 1000))) AS s",
		"RETURN size(string_split(repeat('a', 10000000), '')) AS s",
		"RETURN size(regexp_extract_all(repeat('a', 10000000), 'a')) AS s",
		"RETURN size(list_transform(range(1,60), x -> range(1, 1000000))) AS s",
		"RETURN size(list_transform(range(1,60), x -> to_string(range(1, 1000000)))) AS s",
		"RETURN size(regexp_split_to_array(repeat('a', 10000000), 'a')) AS s",
	} {
		t.Run(q, func(t *testing.T) {
			start := time.Now()
			alloc, held, err := runPooled(t, q, 10*time.Second)
			require.Error(t, err)
			assert.Equal(t, ClassResourceLimit, errClass(t, err), "%v", err)
			assert.Equal(t, bufferFullMessage, err.Error())
			assertAllocBounded(t, alloc)
			assert.Zero(t, held, "the pool must be released")
			assert.Less(t, time.Since(start), 2*time.Second*raceSlowdown)
		})
	}
}

// What a row's expressions build is released once the row has passed on,
// so a scan that builds a little per row is not charged for every row.
func TestPoolReleasesEachRowsValues(t *testing.T) {
	for _, q := range []string{
		"UNWIND range(1, 100000) AS x RETURN count(repeat('a', 1000)) AS s",
		"UNWIND range(1, 100000) AS x WITH x WHERE size(repeat('a', 1000)) > 0 RETURN count(*) AS s",
		"UNWIND range(1, 100000) AS x WITH x ORDER BY size(repeat('a', 1000)) + x LIMIT 1 RETURN x",
		"RETURN size(list_filter(range(1, 100000), x -> size(repeat('a', 1000)) > 0)) AS s",
	} {
		t.Run(q, func(t *testing.T) {
			_, held, err := runPooled(t, q, 10*time.Second)
			require.NoError(t, err)
			assert.Zero(t, held)
		})
	}
}

// Sizes from arguments near the integer limits are computed without
// overflow and refused as the buffer-pool error, never a panic.
func TestHugeSizesAreRefused(t *testing.T) {
	for _, q := range []string{
		"RETURN repeat('ab', 4611686018427387904) AS s",
		"RETURN repeat('a', 9223372036854775807) AS s",
		// 4 × (2^62+1) wraps to 4 when multiplied
		"RETURN repeat('abcd', 4611686018427387905) AS s",
		"RETURN lpad('a', 4000000000, 'b') AS s",
		"RETURN rpad('a', 9223372036854775807, 'bc') AS s",
		"RETURN lpad('a', 20000000, 'b') AS s",
		"RETURN size(range(1, 9223372036854775807)) AS s",
		"RETURN size(range(-9223372036854775808, 9223372036854775807, 2)) AS s",
	} {
		t.Run(q, func(t *testing.T) {
			alloc, _, err := runPooled(t, q, 10*time.Second)
			require.Error(t, err)
			assert.Equal(t, bufferFullMessage, err.Error())
			assert.Less(t, alloc, uint64(1<<20))
		})
	}
	cat, snap := testCatalog(t), testGraph(t)
	assert.Equal(t, []string{"string(aab) | string(xyx) | int64(2)"}, run(t, cat, snap, "RETURN lpad('b', 3, 'a'), rpad('x', 3, 'yx'), size(range(9223372036854775806, 9223372036854775807))", nil).rows)
}

// A deadline stops a function that computes long without allocating.
func TestDeadlineStopsLongFunction(t *testing.T) {
	start := time.Now()
	alloc, _, err := runPooled(t, "RETURN levenshtein(repeat('a', 40000), repeat('b', 40000)) AS s", 50*time.Millisecond)
	require.Error(t, err)
	assert.Equal(t, ClassInterrupted, errClass(t, err))
	assert.Less(t, time.Since(start), time.Second*raceSlowdown)
	assert.Less(t, alloc, uint64(4<<20))
}

// panicStage is an executor bug.
type panicStage struct{}

func (panicStage) open(*runner, sink) sink { panic("executor bug") }

// A panic that is not a query failure becomes that query's runtime error,
// and the pool is released.
func TestPanicIsQueryError(t *testing.T) {
	pool := NewMemPool(testPool)
	p := &Plan{cols: []string{"x"}, branches: []*singlePlan{{nslots: 1, stages: []stage{panicStage{}}}}, sets: newPropSets(), cat: testCatalog(t)}
	_, err := p.Run(context.Background(), testGraph(t), nil, RunOptions{Pool: pool})
	require.Error(t, err)
	assert.Equal(t, ClassRuntime, errClass(t, err))
	assert.Contains(t, err.Error(), "executor bug")
	assert.Zero(t, pool.Used())
}

// Binding runs no function: a costly constant call compiles at once, and
// runs bounded by the query's deadline and pool. An operator constant is
// still folded, so its failure is the compile's.
func TestFoldRunsNoFunction(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	for _, q := range []string{
		"RETURN levenshtein(repeat('a', 30000), repeat('b', 30000)) AS s",
		"RETURN lpad('a', 4000000000, 'b') AS s",
		"MATCH (n) WHERE size(repeat('a', 100000000)) > 0 RETURN count(*) AS s",
	} {
		t.Run(q, func(t *testing.T) {
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			p, err := Compile(context.Background(), cat, q, Options{})
			require.NoError(t, err)
			assert.Less(t, time.Since(start), 100*time.Millisecond*raceSlowdown)
			_, err = p.Run(context.Background(), snap, nil, RunOptions{Deadline: time.Now().Add(50 * time.Millisecond), Pool: NewMemPool(testPool)})
			require.Error(t, err)
			runtime.ReadMemStats(&after)
			assertAllocBounded(t, after.TotalAlloc-before.TotalAlloc)
		})
	}
	assert.Equal(t, "Runtime exception: Modulo by zero.", run(t, cat, snap, "RETURN 5 % 0, [1, 'a']", nil).err.Message)
	// A constant of operators that outgrows the fold's own pool is left to run time.
	long := "RETURN size('a'" + strings.Repeat(" + 'a'", 5000) + ") AS s"
	start := time.Now()
	_, err := Compile(context.Background(), cat, long, Options{})
	require.NoError(t, err)
	assert.Less(t, time.Since(start), time.Second*raceSlowdown)
	assert.Equal(t, []string{"int64(5001)"}, run(t, cat, snap, long, nil).rows)
}

// A compile cancelled before it starts stops at once, and so does one
// cancelled while it binds a single long expression (a query of many
// clauses and items is TestCompile_StopsOnceTheContextIsDone).
func TestCompileHonoursContext(t *testing.T) {
	cat := testCatalog(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Compile(ctx, cat, "RETURN 1 AS x", Options{})
	require.Error(t, err)
	assert.Equal(t, ClassInterrupted, errClass(t, err))

	// Cancelled once parsing is done, the binding of a long expression of
	// calls (never folded) stops on its own context checks.
	q := "RETURN abs(1)" + strings.Repeat(" + abs(1)", 6000)
	probe := &countingCtx{Context: context.Background()}
	_, err = cypher.ParseContext(probe, q)
	require.NoError(t, err)
	_, err = Compile(&countingCtx{Context: context.Background(), failAt: probe.calls + 1}, cat, q, Options{})
	require.Error(t, err)
	assert.Equal(t, ClassInterrupted, errClass(t, err))
}

// A long expression binds in time linear in its length: its name is a
// tree rendered once, not a string copied into every enclosing name.
func TestCompileLongExpressionIsLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("binds the longest expressions the parser's caps allow")
	}
	cat := testCatalog(t)
	for _, c := range []struct {
		q string
		n int
	}{
		{"RETURN 1" + strings.Repeat("+1", 20000), 20000},
		{"RETURN true" + strings.Repeat(" IS NULL", 8000), 8000},
		{"RETURN 'a'" + strings.Repeat(" + 'a'", 10000), 10000},
	} {
		start := time.Now()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		p, err := Compile(context.Background(), cat, c.q, Options{})
		runtime.ReadMemStats(&after)
		require.NoError(t, err)
		assert.Less(t, time.Since(start), 2*time.Second*raceSlowdown, "%.20s", c.q)
		// About 1.5 KiB a term when linear; copying names level by level
		// allocates tens of KiB a term at these lengths.
		assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(4<<10*c.n), "%.20s", c.q)
		assert.Greater(t, len(p.Columns()[0]), c.n)
	}
	p, err := Compile(context.Background(), cat, "RETURN 1 + 2 * 3, ('a' + 'b') IS NULL", Options{})
	require.NoError(t, err)
	assert.Equal(t, []string{"+(1,*(2,3))", "IS_NULL(+(a,b))"}, p.Columns())
}
