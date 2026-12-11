package graphnative

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const deepMessage = "Runtime exception: value nested deeper than 64 levels."

// A value built a level at a time is refused at the depth cap, before any
// walk over it could outgrow the goroutine stack: a stack overflow is
// fatal, so this test's binary surviving the probes is the proof.
func TestDepthCapRefusesDeepValues(t *testing.T) {
	for _, q := range []string{
		"WITH list_reduce(range(1, 2000000), (acc, y) -> [acc]) AS z RETURN size(to_string(z)) AS s",
		"RETURN size(list_reduce(range(1, 2000000), (acc, y) -> list_creation(acc))) AS s",
		"RETURN size(list_reduce(range(1, 2000000), (acc, y) -> list_append([], acc))) AS s",
		"RETURN size(list_reduce(range(1, 2000000), (acc, y) -> list_prepend([], acc))) AS s",
		"RETURN size(list_reduce(range(1, 2000000), (acc, y) -> {a: acc})) AS s",
		"RETURN size(list_reduce(range(1, 2000000), (acc, y) -> [{a: acc}])) AS s",
		"UNWIND range(1, 100) AS x RETURN list_reduce(range(1, 2000000), (acc, y) -> [acc]) = [] AS s",
	} {
		t.Run(q, func(t *testing.T) {
			start := time.Now()
			_, held, err := runPooled(t, q, 10*time.Second)
			require.Error(t, err)
			assert.Equal(t, ClassResourceLimit, errClass(t, err))
			assert.Equal(t, deepMessage, err.Error())
			assert.Zero(t, held)
			assert.Less(t, time.Since(start), time.Second*raceSlowdown)
		})
	}
	// Without a pool nothing but the cap stops the nesting.
	start := time.Now()
	got := run(t, testCatalog(t), testGraph(t), "WITH list_reduce(range(1, 6000000), (acc, y) -> [acc]) AS z RETURN size(to_string(z)) AS s", nil)
	require.NotNil(t, got.err)
	assert.Equal(t, deepMessage, got.err.Message)
	assert.Less(t, time.Since(start), time.Second*raceSlowdown)
}

// The cap is the deepest a value may be: 64 levels build, compare, group,
// render and convert; 65 do not.
func TestDepthCapAllowsItsDepth(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	deep := "list_reduce(range(1, 65), (acc, y) -> [acc])"
	got := run(t, cat, snap, "WITH "+deep+" AS z RETURN size(to_string(z)) AS s, z = z AS eq, count(DISTINCT z) AS n", nil)
	require.Nil(t, got.err)
	assert.Equal(t, []string{"int64(129) | bool(true) | int64(1)"}, got.rows)
	got = run(t, cat, snap, "RETURN "+deep+" AS z", nil)
	require.Nil(t, got.err)
	assert.Equal(t, strings.Repeat("[", 64)+"int64(1)"+strings.Repeat("]", 64), got.rows[0])
	got = run(t, cat, snap, "RETURN ["+deep+"] AS z", nil)
	require.NotNil(t, got.err)
	assert.Equal(t, deepMessage, got.err.Message)
}

// A parameter is held to the cap too, before the run starts.
func TestDepthCapRefusesDeepParameters(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	nest := func(n int) any {
		var v any = int64(1)
		for range n {
			v = []any{v}
		}
		return v
	}
	got := run(t, cat, snap, "RETURN size($p) AS s", map[string]any{"p": nest(maxValueDepth)})
	require.Nil(t, got.err)
	got = run(t, cat, snap, "RETURN size($p) AS s", map[string]any{"p": nest(maxValueDepth + 1)})
	require.NotNil(t, got.err)
	assert.Contains(t, got.err.Message, "value nested deeper than 64 levels")
	got = run(t, cat, snap, "RETURN size($p) AS s", map[string]any{"p": map[string]any{"a": nest(maxValueDepth)}})
	require.NotNil(t, got.err)
	assert.Contains(t, got.err.Message, "value nested deeper than 64 levels")
}

// Each recursive walk refuses a value past the cap itself, whatever its
// stored depth says: the second guard behind construction.
func TestDepthCheckedWalks(t *testing.T) {
	var v any = int64(1)
	for range maxValueDepth + 1 {
		v = subList([]any{v}, 1) // a depth that lies
	}
	r := &runner{ctx: context.Background()}
	for name, walk := range map[string]func(){
		"size":    func() { r.valueBytes(v, 1<<40) },
		"string":  func() { r.valueString(v) },
		"key":     func() { r.rowKey([]any{v}) },
		"compare": func() { r.compareValues(v, v) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				qe, ok := recover().(queryError)
				require.True(t, ok, "the walk must fail as a query error")
				assert.Equal(t, deepMessage, qe.err.Message)
			}()
			walk()
		})
	}
}

// A loop over a list ticks as it goes: a query whose rows each scan a long
// list stops at its deadline, not once every scan is done.
func TestDeadlineStopsListScans(t *testing.T) {
	for _, q := range []string{
		"WITH range(1, 1000000) AS l UNWIND range(1, 100000) AS u WITH l, u WHERE -u IN l RETURN count(*) AS s",
		"RETURN list_has_any(range(1, 800000), range(-800000, -1)) AS s",
		"RETURN list_has_all(range(1, 800000), range(800000, 1, -1)) AS s",
		"WITH range(1, 1000000) AS l, range(1, 1000000) AS m UNWIND range(1, 100000) AS u WITH l, m, u WHERE l = m AND u < 0 RETURN count(*) AS s",
		"WITH range(1, 500000) AS l UNWIND range(1, 100000) AS u RETURN sum(size(to_string(l))) AS s",
		"WITH range(1, 1000000) AS l UNWIND range(1, 100000) AS u RETURN sum(list_position(l, -u)) AS s",
	} {
		t.Run(q, func(t *testing.T) {
			start := time.Now()
			_, held, err := runPooled(t, q, 200*time.Millisecond)
			require.Error(t, err)
			assert.Equal(t, ClassInterrupted, errClass(t, err), "%v", err)
			assert.Zero(t, held)
			assert.Less(t, time.Since(start), 900*time.Millisecond*raceSlowdown)
		})
	}
}

// regexp_extract's group must be one the pattern has.
func TestRegexpGroupIsValidated(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	for _, q := range []string{
		"RETURN regexp_extract('abc', '(b)', -1) AS s",
		"RETURN regexp_extract('abc', '(b)', 2) AS s",
		"RETURN regexp_extract_all('abc', '(b)', -1) AS s",
		"RETURN regexp_extract_all('abc', 'b', 1) AS s",
		"RETURN regexp_extract('abc', 'z', -9223372036854775808) AS s",
	} {
		got := run(t, cat, snap, q, nil)
		require.NotNil(t, got.err, q)
		assert.Equal(t, ClassRuntime, got.err.Class, q)
		assert.Contains(t, got.err.Message, "Cannot access group", q)
	}
	got := run(t, cat, snap, "RETURN regexp_extract('abc', '(b)', 1), regexp_extract('abc', '(z)', 1), regexp_extract_all('abcb', '(b)', 1)", nil)
	require.Nil(t, got.err)
	assert.Equal(t, []string{"string(b) | string() | [string(b),string(b)]"}, got.rows)
}

// A result holds its pool until its rows are converted or closed, so the
// memory a caller converts is still charged while it converts.
func TestResultHeldUntilConverted(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	pool := NewMemPool(testPool)
	p, err := Compile(context.Background(), cat, "UNWIND range(1, 1000) AS x RETURN repeat('a', 1000) AS s", Options{})
	require.NoError(t, err)
	rows, err := p.Run(context.Background(), snap, nil, RunOptions{Pool: pool})
	require.NoError(t, err)
	held := pool.Used()
	assert.Greater(t, held, int64(1000*1000))
	for rows.HasNext() {
		_, err := rows.Next()
		require.NoError(t, err)
		if rows.HasNext() {
			assert.Equal(t, held, pool.Used(), "held while rows remain")
		}
	}
	assert.Zero(t, pool.Used(), "released with the last row")
	rows.Close()
	assert.Zero(t, pool.Used(), "Close after the last row is a no-op")

	rows, err = p.Run(context.Background(), snap, nil, RunOptions{Pool: pool})
	require.NoError(t, err)
	assert.Equal(t, held, pool.Used())
	rows.Close()
	rows.Close()
	assert.Zero(t, pool.Used(), "Close releases once")
}
