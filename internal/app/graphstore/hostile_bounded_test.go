package graphstore

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/graphquery"
)

// The standing invariant for caller-supplied Cypher, through the real
// Service and engine (lanes, pools and swap lock): every query a user can
// type ends within its deadline, keeps the live heap within twice its lane's
// memory pool, does not panic, gives back all it charged, and never holds
// up a light internal read running beside it. A query may be refused, fail
// with a full buffer pool, time out, fail with a runtime error, or answer.
//
// No light-read assertion is a wall-clock bound: on a loaded machine every
// read is slow, and the hostile query's allocation drags readers into GC
// assists. The baseline is measured in the same run instead: a second
// reader runs the same light read on a control Service with the same graph,
// which the hostile query cannot hold up, so both readers see the same CPU
// and GC load. A query that holds light reads up lets at most two through
// while it runs (one already past the point it would wait, one released as
// it returns), however many the control reader finishes in that time.

// hostileMemoryMB is GRAPH_MEMORY_MB for the harness: the cypher pool is
// half of it.
const hostileMemoryMB = 64

const (
	// hostileSlack is how far past its deadline a query may return on an
	// idle machine; four times the scheduler lag measured in the run is added.
	hostileSlack = 250 * time.Millisecond * raceSlowdown
	// maxLag caps the measured lag the deadline slack may add, so a sampler
	// stalled for seconds cannot excuse a query that ignores its deadline.
	maxLag = 500 * time.Millisecond * raceSlowdown
	// lightReadPause is each light reader's pause between reads.
	lightReadPause = 5 * time.Millisecond
	// lightControlGate is how many control reads must finish inside a run
	// before more than lightHeldMax light reads beside the query must too.
	lightControlGate = 12
	lightHeldMax     = 2
)

// The outcome classes a hostile query may end in.
const (
	hostileOK         = "ok"
	hostileRejected   = "rejected"
	hostileBufferFull = "buffer-full"
	hostileTimeout    = "timeout"
	hostileRuntime    = "runtime"
	hostilePanic      = "panic"
)

type hostileHarness struct {
	// gated counts the runs long enough for the light-read check to apply.
	gated atomic.Int32
	// checked counts the runs that reached the checks at all.
	checked   atomic.Int32
	svc       *Service
	eng       *nativeEngine
	poolBytes int64
	// control holds the same graph; no hostile query runs on it.
	control *Service
}

func newHostileHarness(t *testing.T) *hostileHarness {
	t.Helper()
	open := func() *Service {
		svc, err := newService(nativeFactory(hostileMemoryMB, 0), hostileMemoryMB<<20, "")
		require.NoError(t, err)
		t.Cleanup(svc.Close)
		a, e, s := syntheticGraph(7, 40, 60)
		require.NoError(t, svc.SyncFromSources(context.Background(), 1, stubAssets{a}, stubEdges{e}, stubSignals{s}))
		return svc
	}
	svc := open()
	db, err := svc.engine()
	require.NoError(t, err)
	eng, ok := db.(*nativeEngine)
	require.True(t, ok)
	// A low GC target keeps the heap-objects metric close to the live heap.
	prev := debug.SetGCPercent(20)
	t.Cleanup(func() { debug.SetGCPercent(prev) })
	return &hostileHarness{svc: svc, eng: eng, poolBytes: hostileMemoryMB << 20 / 2, control: open()}
}

type hostileOutcome struct {
	class    string
	err      error
	elapsed  time.Duration
	peakHeap int64
	// light is the light reads beside the query, control those on the
	// control Service; lag is the longest the heap sampler's ticker fired
	// late.
	light   lightReads
	control lightReads
	lag     time.Duration
}

// lightReads is one light reader's record over a hostile run.
type lightReads struct {
	longest time.Duration
	reads   int
	// inside is the reads that started and finished while the query ran.
	inside int
	err    error
	spans  [][2]time.Time
}

// lightReader runs light internal reads on svc until stop is closed.
func lightReader(svc *Service, stop <-chan struct{}, out *lightReads, done chan<- struct{}) {
	defer close(done)
	for {
		select {
		case <-stop:
			return
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		start := time.Now()
		_, _, _, err := svc.NodeCounts(ctx)
		cancel()
		end := time.Now()
		out.spans = append(out.spans, [2]time.Time{start, end})
		out.longest = max(out.longest, end.Sub(start))
		out.reads++
		if err != nil && out.err == nil {
			out.err = err
		}
		time.Sleep(lightReadPause)
	}
}

// countInside sets inside to the reads within [start, end].
func (r *lightReads) countInside(start, end time.Time) {
	for _, sp := range r.spans {
		if !sp[0].Before(start) && !sp[1].After(end) {
			r.inside++
		}
	}
	r.spans = nil
}

// heapObjects reads one heap metric: the heap held by objects, live or not
// yet swept, or the heap the last collection marked live.
func heapObjects(s []metrics.Sample) int64 {
	metrics.Read(s)
	return int64(s[0].Value.Uint64())
}

// run runs q on the caller-Cypher lane with deadline, sampling the heap and
// running light internal reads until it returns.
func (h *hostileHarness) run(q string, deadline time.Duration) hostileOutcome {
	runtime.GC()
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	base := heapObjects(sample)
	var peak atomic.Int64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	var out hostileOutcome
	go func() {
		defer close(sampled)
		s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		live := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
		const period = 500 * time.Microsecond
		tick := time.NewTicker(period)
		defer tick.Stop()
		last := time.Now()
		for {
			v := heapObjects(s) - base
			if v > 2*h.poolBytes {
				// Past the bound, count what a full collection marks: on a
				// loaded machine the collector falls behind, and garbage
				// (including what the query allocates during the
				// collection) is not live heap.
				runtime.GC()
				v = heapObjects(live) - base
				// The collection is the sampler's own work, not scheduler lag.
				last = time.Now()
			}
			if v > peak.Load() {
				peak.Store(v)
			}
			select {
			case <-stop:
				return
			case <-tick.C:
				now := time.Now()
				out.lag = min(max(out.lag, now.Sub(last)-period), maxLag)
				last = now
			}
		}
	}()
	lightDone, controlDone := make(chan struct{}), make(chan struct{})
	go lightReader(h.svc, stop, &out.light, lightDone)
	go lightReader(h.control, stop, &out.control, controlDone)
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	start := time.Now()
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("Runtime exception: internal error: %v", r)
			}
		}()
		_, err = h.svc.RunCypher(ctx, q, 0, 0)
	}()
	end := time.Now()
	out.elapsed = end.Sub(start)
	cancel()
	close(stop)
	<-sampled
	<-lightDone
	<-controlDone
	out.light.countInside(start, end)
	out.control.countInside(start, end)
	out.err = err
	out.class = hostileClass(err)
	out.peakHeap = peak.Load()
	return out
}

func hostileClass(err error) string {
	switch {
	case err == nil:
		return hostileOK
	case strings.Contains(err.Error(), "internal error"):
		return hostilePanic
	case errors.Is(err, explore.ErrQueryTimeout), errors.Is(err, context.DeadlineExceeded):
		return hostileTimeout
	case strings.Contains(err.Error(), "buffer pool is full"):
		return hostileBufferFull
	case errors.Is(err, explore.ErrInvalidQuery), errors.Is(err, ErrReadOnly):
		return hostileRejected
	}
	return hostileRuntime
}

// check runs q and asserts every invariant on its outcome.
func (h *hostileHarness) check(t *testing.T, name, q string, deadline time.Duration, mustFail bool) {
	t.Helper()
	o := h.run(q, deadline)
	h.log(t, name, o)
	h.checked.Add(1)
	assert.NotEqual(t, hostilePanic, o.class, "%s panicked: %v", name, o.err)
	if mustFail {
		assert.NotEqual(t, hostileOK, o.class, "%s must be an error", name)
	}
	assert.LessOrEqual(t, o.elapsed, deadline+hostileSlack+4*o.lag, "%s ran past its deadline", name)
	assert.LessOrEqual(t, o.peakHeap, 2*h.poolBytes, "%s: live heap past twice the cypher pool", name)
	assert.Zero(t, h.eng.cypherPool.Used(), "%s left cypher pool memory charged", name)
	assert.Zero(t, h.eng.pool.Used(), "%s left internal pool memory charged", name)
	require.NoError(t, o.light.err, "%s failed a light internal read", name)
	require.NoError(t, o.control.err, "%s: the control light read failed", name)
	if o.control.inside >= lightControlGate {
		h.gated.Add(1)
	}
	if !heldUp(o) {
		return
	}
	// A query that holds light reads up does so every time it runs; a
	// reader thread the OS parked once does not repeat.
	again := h.run(q, deadline)
	h.log(t, name+" (again)", again)
	assert.False(t, heldUp(again),
		"%s held up light internal reads twice: %d and %d finished during its runs of %s and %s, %d and %d on the control graph",
		name, o.light.inside, again.light.inside, o.elapsed.Round(time.Millisecond), again.elapsed.Round(time.Millisecond),
		o.control.inside, again.control.inside)
}

// requireLightReadsChecked fails a test none of whose runs lasted long enough
// for the light-read check to apply: a check that never applies cannot fail.
// runs is how many runs the whole test makes; when -run narrowed it to fewer,
// the runs that would meet the gate may be the ones left out, so it is not
// required.
func (h *hostileHarness) requireLightReadsChecked(t *testing.T, runs int) {
	t.Helper()
	if n := int(h.checked.Load()); n < runs {
		t.Logf("light-read gate not required: %d of %d runs reached the checks (-run narrowed the test)", n, runs)
		return
	}
	require.Positive(t, h.gated.Load(), "no run met the light-read gate (%d control reads), so light reads were never checked", lightControlGate)
}

// heldUp reports whether light reads beside the query fell to what a query
// holding them up lets through, while the control reader kept going.
func heldUp(o hostileOutcome) bool {
	return o.control.inside >= lightControlGate && o.light.inside <= lightHeldMax
}

func (h *hostileHarness) log(t *testing.T, name string, o hostileOutcome) {
	t.Helper()
	t.Logf("%-28s class=%-11s elapsed=%-8s peak=%.2fx pool light=%s/%d reads/%d inside (control %d inside) lag=%s err=%v",
		name, o.class, o.elapsed.Round(time.Millisecond), float64(o.peakHeap)/float64(h.poolBytes),
		o.light.longest.Round(time.Millisecond), o.light.reads, o.light.inside, o.control.inside,
		o.lag.Round(time.Millisecond), o.err)
}

// hasValueDepthCap reports whether the executor refuses values nested past
// a depth cap: without one, the deep-nesting probe overflows the goroutine
// stack, which no recover catches.
func (h *hostileHarness) hasValueDepthCap() bool {
	_, err := h.svc.RunCypher(context.Background(),
		"WITH list_reduce(range(1, 100000), (acc, y) -> [acc]) AS z RETURN size(to_string(z)) AS s", 0, 0)
	return err != nil && !errors.Is(err, explore.ErrQueryTimeout)
}

func TestHostileQueriesStayBounded(t *testing.T) {
	h := newHostileHarness(t)
	type hostileCase struct {
		name     string
		query    string
		mustFail bool
		deep     bool
	}
	cases := []hostileCase{
		{name: "unwind repeat", query: "UNWIND range(1, 40) AS x RETURN repeat('a', 16000000) AS s"},
		{name: "collect repeat", query: "UNWIND range(1, 40) AS x RETURN collect(repeat('a', 16000000)) AS s"},
		{name: "size collect repeat", query: "UNWIND range(1, 40) AS x RETURN size(collect(repeat('a', 16000000))) AS s"},
		{name: "transform repeat", query: "RETURN list_transform(range(1, 40), x -> repeat('a', 16000000)) AS s"},
		{name: "transform lpad", query: "RETURN size(list_transform(range(1, 60), x -> lpad('a', 300000000, 'b'))) AS s"},
		{name: "transform range", query: "RETURN size(list_transform(range(1, 60), x -> to_string(range(1, 1000000)))) AS s"},
		{name: "string doubling", query: "RETURN size(list_reduce(list_transform(range(1, 40), x -> 'a'), (acc, x) -> acc + acc)) AS s"},
		{name: "list doubling", query: "RETURN size(list_reduce(list_transform(range(1, 40), x -> [1]), (acc, x) -> acc + acc)) AS s"},
		{name: "reduce doubling", query: "RETURN size(reduce(acc = 'a', x IN range(1, 40) | acc + acc)) AS s"},
		{name: "levenshtein", query: "RETURN levenshtein(repeat('a', 20000), repeat('b', 20000)) AS s"},
		{name: "lpad 4e9", query: "RETURN lpad('a', 4000000000, 'b') AS s"},
		{name: "repeat maxint", query: "RETURN repeat('a', 9223372036854775807) AS s"},
		{name: "huge range", query: "RETURN size(range(1, 9223372036854775807)) AS s"},
		{name: "huge stepped range", query: "RETURN size(range(-9223372036854775808, 9223372036854775807, 2)) AS s"},
		{name: "deep nesting", query: "WITH list_reduce(range(1, 6000000), (acc, y) -> [acc]) AS z RETURN size(to_string(z)) AS s", deep: true},
		{name: "deep nesting in pool", query: "WITH list_reduce(range(1, 200000), (acc, y) -> [acc]) AS z RETURN size(to_string(z)) AS s", deep: true},
		{name: "2k-node cross product", query: "MATCH " + strings.Repeat("(a),", 2000) + "(b) RETURN count(*) AS s"},
		{name: "list_has_any", query: "RETURN list_has_any(range(1, 1000000), range(1000001, 2000000)) AS s"},
		{name: "list_has_any in pool", query: "RETURN list_has_any(range(1, 250000), range(250001, 500000)) AS s"},
		{name: "IN-list scan in pool", query: "WITH range(1, 500000) AS l UNWIND range(-100000, -1) AS x WITH l, x WHERE x IN l RETURN count(*) AS s"},
		{name: "IN-list scan", query: "WITH range(1, 1000000) AS l UNWIND range(-1000, -1) AS x WITH l, x WHERE x IN l RETURN count(*) AS s"},
		{name: "per-row range in filter", query: "MATCH (n) WHERE size(list_transform(range(1, 3000), x -> size(range(1, 10000)))) > 0 RETURN count(*) AS s"},
		{name: "regexp split", query: "RETURN size(regexp_split_to_array(repeat('a,', 8000000), ',')) AS s"},
		{name: "string split", query: "RETURN size(string_split(repeat('a', 10000000), '')) AS s"},
		{name: "regexp extract all", query: "RETURN size(regexp_extract_all(repeat('a', 10000000), 'a')) AS s"},
		{name: "regexp replace", query: "RETURN size(regexp_replace(repeat('a', 1000000), 'a', repeat('b', 1000), 'g')) AS s"},
		{name: "replace", query: "RETURN size(replace(repeat('a', 1000000), 'a', repeat('b', 1000))) AS s"},
		{name: "path collect", query: "MATCH p = (a)-[*1..3]-(b) RETURN collect(p) AS s"},
		{name: "unbounded var-length", query: "MATCH (a)-[*]->(b) RETURN count(*) AS s"},
		{name: "regexp_extract group -1", query: "RETURN regexp_extract('abc', '(a)', -1) AS s", mustFail: true},
	}
	// Each repeated form at 200k terms (refused by its length) and at the
	// longest query the parser accepts. A nested form closes each unit it
	// opens.
	for _, f := range []struct{ name, prefix, unit, middle, closer, suffix string }{
		{"hop pattern", "MATCH (a)", "-[]->()", "", "", " RETURN count(*) AS s"},
		{"plus", "RETURN 1", "+1", "", "", " AS s"},
		{"string plus", "RETURN 'a'", " + 'a'", "", "", " AS s"},
		{"IS NULL OR", "WITH 1 AS x RETURN x IS NULL", " OR x IS NULL", "", "", " AS s"},
		{"NOT", "RETURN ", "NOT ", "true", "", " AS s"},
		{"negation", "RETURN ", "- ", "1", "", " AS s"},
		{"subscript", "RETURN [1]", "[0]", "", "", " AS s"},
		{"postfix IS NULL", "RETURN true", " IS NULL", "", "", " AS s"},
		{"comparison", "RETURN 1", " = 1", "", "", " AS s"},
		{"WITH", "WITH 1 AS x ", "WITH x AS x ", "", "", "RETURN x"},
		{"UNION ALL", "RETURN 1 AS x ", "UNION ALL RETURN 1 AS x ", "", "", ""},
		{"nested parens", "RETURN ", "(", "1", ")", " AS s"},
		{"nested lists", "RETURN ", "[", "1", "]", " AS s"},
		{"nested calls", "RETURN ", "abs(", "1", ")", " AS s"},
	} {
		fixed := len(f.prefix) + len(f.middle) + len(f.suffix)
		fit := (cypher.MaxQueryBytes - fixed) / (len(f.unit) + len(f.closer))
		for _, terms := range []int{200000, fit} {
			q := f.prefix + strings.Repeat(f.unit, terms) + f.middle + strings.Repeat(f.closer, terms) + f.suffix
			cases = append(cases, hostileCase{name: fmt.Sprintf("%d x %s", terms, f.name), query: q})
		}
	}
	// WITH * projects every variable in scope: thousands of variables under
	// thousands of stars, the longest query the parser accepts.
	head := starHead(2700, "")
	stars := (cypher.MaxQueryBytes - len(head) - len("RETURN v0")) / len("WITH * ")
	cases = append(cases, hostileCase{name: "many vars x WITH *", mustFail: true,
		query: head + strings.Repeat("WITH * ", stars) + "RETURN v0"})
	const deadline = time.Second
	depthCap := h.hasValueDepthCap()
	runs := 0
	for _, tc := range cases {
		if !tc.deep || depthCap {
			runs++
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.deep && !depthCap {
				t.Skip("no value nesting-depth cap in internal/graphnative yet: this probe overflows the goroutine stack, which kills the process")
			}
			h.check(t, tc.name, tc.query, deadline, tc.mustFail)
		})
	}
	h.requireLightReadsChecked(t, runs)
	t.Run("many cached star variants", func(t *testing.T) { h.checkPlanCacheBounded(t) })
}

// starHead is a WITH binding n variables, named with tag so heads differ.
func starHead(n int, tag string) string {
	vs := make([]string, n)
	for i := range vs {
		vs[i] = fmt.Sprintf("1 AS v%s%d", tag, i)
	}
	return "WITH " + strings.Join(vs, ", ") + " "
}

// checkPlanCacheBounded runs distinct cacheable queries whose plans are
// large for their text, far past the cache's plan count and size budget,
// and checks the cache stays within its budget and the heap with it.
func (h *hostileHarness) checkPlanCacheBounded(t *testing.T) {
	// The heap is measured after a full GC, so the harness's low GC target
	// only slows the loop.
	defer debug.SetGCPercent(debug.SetGCPercent(100))
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	runtime.GC()
	base := heapObjects(sample)
	start := time.Now()
	var peakCache int64
	// Past the plan count cap; the race build runs fewer, still several
	// times the size budget.
	n := 1100
	if raceSlowdown > 1 {
		n = 300
	}
	for i := range n {
		var q string
		switch i % 3 {
		case 0: // as wide as the cache takes: 960 slots
			q = starHead(160, fmt.Sprint(i)) + strings.Repeat("WITH * ", 5) + "RETURN 1 AS s"
		case 1: // wider than the cache takes: 1,120 slots
			q = starHead(160, fmt.Sprint(i)) + strings.Repeat("WITH * ", 6) + "RETURN 1 AS s"
		default: // a 4 KB expression
			q = fmt.Sprintf("RETURN %d", i) + strings.Repeat("+1", 2030) + " AS s"
		}
		require.LessOrEqual(t, len(q), maxCachedQueryBytes)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := h.svc.RunCypher(ctx, q, 0, 0)
		cancel()
		require.NoError(t, err, "query %d", i)
		if i%3 == 1 {
			_, cached := h.eng.plans.Load(planKey(q, cypherMaxPathDepth, nil))
			require.False(t, cached, "a plan wider than maxCachedPlanSlots was cached")
		}
		peakCache = max(peakCache, h.eng.planBytes.Load())
	}
	runtime.GC()
	grown := heapObjects(sample) - base
	t.Logf("%d cacheable plans in %s: cache estimate peak %.1f MB, %d plans held, heap grown %.1f MB",
		n, time.Since(start).Round(time.Millisecond), float64(peakCache)/(1<<20), h.eng.planCount.Load(), float64(grown)/(1<<20))
	assert.LessOrEqual(t, peakCache, int64(maxCachedPlanBytes), "plan cache estimate past its budget")
	assert.LessOrEqual(t, grown, int64(maxCachedPlanBytes)+h.poolBytes, "plans held past the cache's budget")
}

// hostileGen composes the hostile building blocks at random: big strings,
// big lists, per-element blow-ups and doublings, nested.
type hostileGen struct{ r *rand.Rand }

func (g hostileGen) pick(xs ...string) string { return xs[g.r.IntN(len(xs))] }

func (g hostileGen) str(depth int) string {
	if depth <= 0 {
		return g.pick("repeat('a', 16000000)", "repeat('ab', 1000000)", "lpad('a', 20000000, 'b')", "'a'",
			"repeat('a', 1000)", "to_string(range(1, 100000))")
	}
	switch g.r.IntN(4) {
	case 0:
		return "to_string(" + g.list(depth-1) + ")"
	case 1:
		return "concat(" + g.str(depth-1) + ", " + g.str(depth-1) + ")"
	case 2:
		return "repeat(" + g.str(depth-1) + ", " + g.pick("2", "1000", "100000") + ")"
	default:
		return "list_reduce(list_transform(range(1, " + g.pick("20", "40") + "), x -> " + g.str(depth-1) + "), (acc, y) -> acc + acc)"
	}
}

func (g hostileGen) list(depth int) string {
	if depth <= 0 {
		return g.pick("range(1, 1000000)", "range(1, 9223372036854775807)", "[1, 2, 3]", "range(1, 1000)", "range(1, 100000)")
	}
	switch g.r.IntN(4) {
	case 0:
		return "list_transform(range(1, " + g.pick("40", "1000") + "), x -> " + g.str(depth-1) + ")"
	case 1:
		return "string_split(" + g.str(depth-1) + ", '')"
	case 2:
		return "list_concat(" + g.list(depth-1) + ", " + g.list(depth-1) + ")"
	default:
		return "list_reduce(list_transform(range(1, 30), x -> " + g.list(depth-1) + "), (acc, y) -> acc + acc)"
	}
}

func (g hostileGen) query() string {
	switch g.r.IntN(5) {
	case 0:
		return "RETURN size(" + g.str(3) + ") AS s"
	case 1:
		return "RETURN size(" + g.list(3) + ") AS s"
	case 2:
		return "WITH " + g.list(1) + " AS l UNWIND range(1, " + g.pick("1000", "100000") + ") AS u WITH l, u WHERE -u IN l RETURN count(*) AS s"
	case 3:
		return "RETURN list_has_any(" + g.list(2) + ", " + g.list(2) + ") AS s"
	default:
		return "UNWIND range(1, " + g.pick("40", "100000") + ") AS u RETURN count(" + g.str(2) + ") AS s"
	}
}

// The same invariants over seeded random compositions of the blocks.
func TestHostileQueriesStayBoundedRandom(t *testing.T) {
	h := newHostileHarness(t)
	g := hostileGen{r: rand.New(rand.NewPCG(101, 7))}
	const deadline = 250 * time.Millisecond
	const runs = 50
	for i := range runs {
		q := g.query()
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			h.check(t, q, q, deadline, false)
		})
	}
	h.requireLightReadsChecked(t, runs)
}

// A caller query holding its whole lane pool cannot fail an internal read:
// the internal lane's pool is its own (native_engine.go), so a blast walk
// or a named query still has memory while user Cypher is at its cap.
func TestCypherLaneCannotStarveInternalReads(t *testing.T) {
	h := newHostileHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stopHold, held := h.holdCypherPool(ctx, t)

	_, err := h.svc.RunNamedQuery(ctx, "blast_radius_deep", nil)
	require.NoError(t, err)
	var distinct int64
	err = h.svc.withRead(ctx, 5*time.Second, func(q GraphQuerier) error {
		rows, err := q.Query("UNWIND range(1, 300000) AS x RETURN count(DISTINCT x) AS n", nil)
		if err != nil {
			return err
		}
		defer rows.Close()
		row, err := rows.Next()
		if err != nil {
			return err
		}
		distinct = row[0].(int64)
		return nil
	})
	require.NoError(t, err, "an internal read needing over a fifth of a lane pool failed while user Cypher held its pool")
	assert.Equal(t, int64(300000), distinct)
	assert.GreaterOrEqual(t, h.eng.cypherPool.Used(), h.poolBytes*8/10, "the hostile query was still holding its pool")

	stopHold()
	require.Error(t, <-held)
	assert.Zero(t, h.eng.cypherPool.Used())
	assert.Zero(t, h.eng.pool.Used())
}

// holdCypherPool starts a caller query that holds at least 80% of the
// cypher pool until stopped: a list held across a long row loop, sized down
// until it fits the pool.
func (h *hostileHarness) holdCypherPool(ctx context.Context, t *testing.T) (stop func(), held <-chan error) {
	t.Helper()
	for n := 3000000; n >= 100000; n = n * 9 / 10 {
		holdCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		q := fmt.Sprintf("WITH range(1, %d) AS l UNWIND range(1, 10000) AS x UNWIND range(1, 10000) AS y WITH x WHERE x < 0 RETURN count(*) AS s", n)
		go func() {
			_, err := h.svc.RunCypher(holdCtx, q, 0, 0)
			done <- err
		}()
		if h.waitForCypherPool(done) {
			return cancel, done
		}
		cancel()
		require.Eventually(t, func() bool { return h.eng.cypherPool.Used() == 0 }, 5*time.Second, time.Millisecond)
	}
	t.Fatal("no query held 80% of the cypher pool")
	return nil, nil
}

// waitForCypherPool waits up to a second for the cypher pool to be 80%
// held, and gives up early when the query ended (it did not fit).
func (h *hostileHarness) waitForCypherPool(done <-chan error) bool {
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if h.eng.cypherPool.Used() >= h.poolBytes*8/10 {
			return true
		}
		select {
		case <-done:
			return false
		case <-time.After(time.Millisecond):
		}
	}
	return false
}

// A query over the parser's length cap is refused before anything lexes
// it: the read-only checks scan the whole text, and a multi-megabyte query
// would hold a cypher slot for as long as they take.
func TestRunCypherRefusesOverlongQueryUnlexed(t *testing.T) {
	h := newHostileHarness(t)
	q := "RETURN 1" + strings.Repeat(" + 1", 4<<20) + " AS s"
	start := time.Now()
	_, err := h.svc.RunCypher(context.Background(), q, 0, 0)
	took := time.Since(start)
	require.ErrorIs(t, err, explore.ErrInvalidQuery)
	assert.Contains(t, err.Error(), "over the limit of")
	assert.NotContains(t, err.Error(), "Parser exception", "the parser saw the text")
	// Against lexing the same text, timed in the same run, so a loaded
	// machine slows both sides alike.
	// Warm the lexer on a slice of the text first, so the sample is not a
	// cold first call.
	graphquery.IsReadOnly(q[:len(q)/8])
	start = time.Now()
	graphquery.IsReadOnly(q)
	lex := time.Since(start)
	assert.Less(t, took, lex/4, "the refusal took %s; lexing the text takes %s", took, lex)
}
