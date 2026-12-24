package aws

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// cuttingEC2 ends the deadline inside a call and fails it with the context
// error, as an SDK call interrupted by the deadline does.
type cuttingEC2 struct {
	*fakeEC2
	cancel context.CancelFunc
}

func (c cuttingEC2) DescribeSecurityGroups(ctx context.Context, _ *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	c.cancel()
	return nil, ctx.Err()
}

func regionClient(region string, f ec2API) func(context.Context, map[string]string) (ec2API, string, error) {
	return func(context.Context, map[string]string) (ec2API, string, error) { return f, region, nil }
}

func fakeRegion() *fakeEC2 {
	return &fakeEC2{
		sgPages:       []*ec2.DescribeSecurityGroupsOutput{{SecurityGroups: []ec2types.SecurityGroup{{GroupId: awssdk.String("sg-1")}}}},
		instancePages: []*ec2.DescribeInstancesOutput{{}},
	}
}

// expiringCtx is a context whose deadline the test ends by hand: its error is
// context.DeadlineExceeded, as the collection deadline's is, not the
// context.Canceled of a cancellation.
type expiringCtx struct {
	context.Context
	done chan struct{}
	once sync.Once
	mu   sync.Mutex
	err  error
}

func newExpiringCtx(parent context.Context) *expiringCtx {
	return &expiringCtx{Context: parent, done: make(chan struct{})}
}

func (c *expiringCtx) Done() <-chan struct{} { return c.done }

func (c *expiringCtx) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *expiringCtx) expire() {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = context.DeadlineExceeded
		c.mu.Unlock()
		close(c.done)
	})
}

// A region whose calls were interrupted by the deadline is named unread. One
// the deadline cut while it led the sweep is stamped read all the same (it
// had the whole budget); one cancelled while leading is not, as a
// cancellation says nothing about its size.
func TestCollect_RegionCutMidwayIsNamedUnread(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		ctx := newExpiringCtx(t.Context())
		c := &Collector{newClient: regionClient("r1", cuttingEC2{fakeEC2: fakeRegion(), cancel: ctx.expire})}

		res, err := c.Collect(ctx, map[string]string{"region": "r1", "regions": "r1,r2"})

		require.NoError(t, err)
		require.True(t, res.Partial)
		require.Equal(t, []string{"r1", "r2"}, res.UnreadScopes)
		require.Equal(t, []string{"r1"}, res.ReadScopes, "r1 led the sweep, so it is stamped read though cut, and waits its turn next time")
	})
	t.Run("cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := &Collector{newClient: regionClient("r1", cuttingEC2{fakeEC2: fakeRegion(), cancel: cancel})}

		res, err := c.Collect(ctx, map[string]string{"region": "r1", "regions": "r1,r2"})

		require.NoError(t, err)
		require.Equal(t, []string{"r1", "r2"}, res.UnreadScopes)
		require.Empty(t, res.ReadScopes, "a scope cancelled while leading keeps its old stamp")
	})
}

// A region whose calls all return without an error after the deadline (a
// swallowed failure, a partial listing) is still cut: the deadline is read
// from the context, not from reported failures.
func TestCollect_SilentlyCutRegionIsUnread(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		if cfg["region"] == "r2" {
			return cancelingEC2{fakeEC2: fakeRegion(), cancel: cancel}, "r2", nil
		}
		return fakeRegion(), cfg["region"], nil
	}}

	res, err := c.Collect(ctx, map[string]string{"region": "base", "regions": "r1,r2,r3"})

	require.NoError(t, err)
	require.True(t, res.Partial)
	require.Equal(t, []string{"r2", "r3"}, res.UnreadScopes)
	require.Equal(t, []string{"r1"}, res.ReadScopes)
}

func TestRunGlobalScope_CutWhenTheDeadlinePassedWithoutAFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, cut := runGlobalScope(ctx, time.Now(), false, &collect.Result{}, func(context.Context) []string { cancel(); return nil })
	require.ErrorIs(t, cut, context.Canceled, "a scope that returned nil after the deadline is cut")

	_, cut = runGlobalScope(t.Context(), time.Now(), false, &collect.Result{}, func(context.Context) []string { return nil })
	require.NoError(t, cut, "a scope that returned before the deadline is not cut")
}

// Global services hold at most their share of the budget — half behind other
// scopes, all but the regions' reserve when they lead: past it they are cut
// with errGlobalServicesShare, named in the note, while the sweep's own
// context lives on for the scopes behind them. The share is of the whole
// budget, so a scope started late is cut by the sweep's deadline first, with
// its error, and the budget note covers it.
func TestRunGlobalScope_HeldToItsShare(t *testing.T) {
	const budget = 500 * time.Millisecond
	for _, tt := range []struct {
		name     string
		led      bool
		min, max time.Duration
		share    string
	}{
		{"behind other scopes: half", false, 200 * time.Millisecond, 300 * time.Millisecond, "(0s of 1s)"},
		{"leading: all but the regions' reserve", true, 350 * time.Millisecond, 450 * time.Millisecond, "(0s of 1s)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sweepStart := time.Now()
			ctx, cancel := context.WithDeadline(t.Context(), sweepStart.Add(budget))
			defer cancel()
			var res collect.Result
			took, cut := runGlobalScope(ctx, sweepStart, tt.led, &res, func(ctx context.Context) []string { <-ctx.Done(); return []string{"iam", "s3"} })
			require.ErrorIs(t, cut, errGlobalServicesShare)
			require.NotErrorIs(t, cut, context.DeadlineExceeded, "a share cut must not read as the deadline (sweepLedger.finish)")
			require.NoError(t, ctx.Err(), "the sweep goes on")
			require.GreaterOrEqual(t, took, tt.min)
			require.Less(t, took, tt.max)
			require.Equal(t, []string{"global services used their share of the collection budget " + tt.share + "; iam, s3 not fully read; they lead the next sweep"}, res.PartialReasons)
		})
	}

	late, cancelLate := context.WithDeadline(t.Context(), time.Now().Add(50*time.Millisecond))
	defer cancelLate()
	var res collect.Result
	_, cut := runGlobalScope(late, time.Now().Add(-time.Hour), false, &res, func(ctx context.Context) []string { <-ctx.Done(); return nil })
	require.ErrorIs(t, cut, context.DeadlineExceeded)
	require.Empty(t, res.PartialReasons, "the deadline's own note explains a deadline cut")
}

func TestShareCutReason(t *testing.T) {
	require.Equal(t, "global services used their share of the collection budget (16m0s of 20m0s); iam not fully read; they lead the next sweep",
		shareCutReason(16*time.Minute, 20*time.Minute, []string{"iam"}))
	require.Equal(t, "global services used their share of the collection budget (10m0s of 20m0s); some of them not fully read; they lead the next sweep",
		shareCutReason(10*time.Minute, 20*time.Minute, nil))
}

// globalSweeps runs Collect sweeps of regions r1..r3 and a global services
// scope that needs need of each sweep's budget, handing each sweep's read
// stamps to the next the way sync does.
type globalSweeps struct {
	c      *Collector
	cfg    map[string]string
	budget time.Duration
	reads  map[string]time.Time
	n      int
}

func newGlobalSweeps(t *testing.T, budget, need time.Duration) *globalSweeps {
	t.Helper()
	noNetworkCfg(t)
	cfg := staticKeysFor("123456789012")
	cfg["region"], cfg["regions"] = "r1", "r1,r2,r3"
	c := withSTS(&Collector{newClient: regionClient("r1", fakeRegion())}, &fakeSTS{account: "123456789012"})
	c.globalServices = func(ctx context.Context, _ map[string]string, _ string, _ time.Time, _ skipFunc, _ *sweepTally, _ *sync.Mutex, _ *collect.Result) []string {
		select {
		case <-ctx.Done():
			return []string{"iam"}
		case <-time.After(need):
			return nil
		}
	}
	return &globalSweeps{c: c, cfg: cfg, budget: budget, reads: map[string]time.Time{}}
}

func (s *globalSweeps) sweep(t *testing.T) collect.Result {
	t.Helper()
	cfg := maps.Clone(s.cfg)
	cfg[collect.ScopeReadsConfigKey] = collect.EncodeScopeReads(s.reads)
	ctx, cancel := context.WithTimeout(t.Context(), s.budget)
	defer cancel()
	res, err := s.c.Collect(ctx, cfg)
	require.NoError(t, err)
	s.n++
	for _, scope := range res.ReadScopes {
		s.reads[scope] = time.Unix(int64(s.n), 0)
	}
	return res
}

// Global services that never finish and lead the sweep are cut at all but
// the regions' reserve: the regions behind them are still read, the cut is
// named, and global services, unread and not stamped, lead the next sweep.
func TestCollect_GlobalServicesHoldOnlyTheirShare(t *testing.T) {
	s := newGlobalSweeps(t, 4*time.Second, time.Hour)
	s.reads = map[string]time.Time{"r1": time.Unix(2, 0), "r2": time.Unix(2, 0), "r3": time.Unix(2, 0), globalServicesScope: time.Unix(1, 0)}

	res := s.sweep(t)

	require.True(t, res.Partial)
	require.Equal(t, []string{globalServicesScope}, res.UnreadScopes)
	require.ElementsMatch(t, []string{"r1", "r2", "r3"}, res.ReadScopes, "global services leading did not stamp themselves read")
	require.Less(t, res.ScopeDurations[globalServicesScope], 3600*time.Millisecond, "the regions keep their reserve")
	require.Contains(t, res.PartialReasons, "global services used their share of the collection budget (3s of 4s); iam not fully read; they lead the next sweep")
}

// Global services that need 70% of the budget (more than the half they get
// behind other scopes) are read in full within two sweeps, and again at
// least every second sweep after, while every region is read every sweep.
func TestCollect_GlobalServicesNeedingMostOfTheBudgetMakeProgress(t *testing.T) {
	const budget = 1500 * time.Millisecond
	s := newGlobalSweeps(t, budget, budget*7/10)
	lastGlobal := 0
	for sweep := 1; sweep <= 4; sweep++ {
		res := s.sweep(t)
		require.Subset(t, res.ReadScopes, []string{"r1", "r2", "r3"}, "sweep %d: the regions advance", sweep)
		if slices.Contains(res.ReadScopes, globalServicesScope) {
			lastGlobal = sweep
		} else {
			require.Contains(t, res.UnreadScopes, globalServicesScope)
		}
		require.LessOrEqual(t, sweep-lastGlobal, 1, "sweep %d: global services unread for two sweeps running", sweep)
	}
	require.NotZero(t, lastGlobal)
}

func TestSweepLedger(t *testing.T) {
	tests := []struct {
		name         string
		cut          error
		led          bool
		read, unread []string
	}{
		{"read in full", nil, false, []string{"s"}, nil},
		{"read in full, leading", nil, true, []string{"s"}, nil},
		{"deadline cut behind another scope", context.DeadlineExceeded, false, nil, []string{"s"}},
		{"deadline cut while leading: unread, and stamped so it waits its turn", context.DeadlineExceeded, true, []string{"s"}, []string{"s"}},
		{"cancelled behind another scope", context.Canceled, false, nil, []string{"s"}},
		{"cancelled while leading: unread, and its old stamp kept", context.Canceled, true, nil, []string{"s"}},
		{"cut by its share while leading: unread, and its old stamp kept", errGlobalServicesShare, true, nil, []string{"s"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var l sweepLedger
			l.finish("s", tt.cut, tt.led)
			require.Equal(t, tt.read, l.read)
			require.Equal(t, tt.unread, l.unread)
		})
	}
}

// A scope too big for the whole budget is cut every time it runs. Were it to
// keep its old stamp it would lead every sweep and no other scope would be
// read again; stamped when it leads, it waits its turn, and every scope that
// fits is read within N sweeps.
func TestCollect_OverBudgetScopeDoesNotStarveTheOthers(t *testing.T) {
	regions := []string{"a", "big", "b", "c", "d"}
	s := &budgetedSweeps{cost: map[string]float64{"a": 1, "big": 10, "b": 1, "c": 1, "d": 1}, budget: 2.5}
	c := s.collector()

	readIn := map[string][]int{}
	const sweeps = 15
	for sweep := 1; sweep <= sweeps; sweep++ {
		_, read := s.sweep(t, c, "a,big,b,c,d")
		for _, r := range read {
			readIn[r] = append(readIn[r], sweep)
		}
	}
	for _, r := range regions {
		if r == "big" {
			continue
		}
		last := 0
		for _, sweep := range readIn[r] {
			require.LessOrEqual(t, sweep-last, len(regions), "%s waited %d sweeps: %v", r, sweep-last, readIn[r])
			last = sweep
		}
		require.Less(t, sweeps-last, len(regions), "%s unread since sweep %d: %v", r, last, readIn[r])
	}
}

// Global services are unread only when they did not run or were cut off. Ones
// that ran to the end of a live context, failures and all, are read.
func TestCollect_GlobalServicesAreUnreadOnlyWhenCut(t *testing.T) {
	noNetworkCfg(t)
	// Static keys, not a role: with a role, the dead endpoint is STS too, and
	// a sweep that cannot get credentials stops (TestCollect_STSUnreachableStopsTheSweepOnce).
	cfg := map[string]string{"aws_access_key_id": "AKIA", "aws_secret_access_key": "secret", "regions": "r1"}
	sts := &fakeSTS{account: "123456789012"}

	t.Run("deadline before global services", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := withSTS(&Collector{newClient: regionClient("r1", cuttingEC2{fakeEC2: fakeRegion(), cancel: cancel})}, sts)
		res, err := c.Collect(ctx, cfg)
		require.NoError(t, err)
		require.Equal(t, []string{"r1", globalServicesScope}, res.UnreadScopes)
	})

	t.Run("live context", func(t *testing.T) {
		c := withSTS(&Collector{newClient: regionClient("r1", fakeRegion())}, sts)
		res, err := c.Collect(t.Context(), cfg)
		require.NoError(t, err)
		require.True(t, res.Partial, "the global services failed against the dead endpoint")
		require.Empty(t, res.UnreadScopes, "failing is not being cut off")
		require.ElementsMatch(t, []string{"r1", globalServicesScope}, res.ReadScopes)
		require.Contains(t, res.ScopeDurations, globalServicesScope)
	})
}

// budgetedSweeps runs Collect sweeps over regions that each cost a fixed share
// of a per-sweep budget; the region that overspends it is cut midway, as the
// collection deadline does. Each sweep's ReadScopes are stamped with the sweep
// number and handed to the next sweep the way sync does.
type budgetedSweeps struct {
	mu     sync.Mutex
	cost   map[string]float64
	budget float64
	spent  float64
	cancel context.CancelFunc
	order  []string
	reads  map[string]time.Time
	n      int
}

type budgetEC2 struct {
	*fakeEC2
	s      *budgetedSweeps
	region string
}

func (b budgetEC2) DescribeSecurityGroups(ctx context.Context, in *ec2.DescribeSecurityGroupsInput, opts ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	b.s.mu.Lock()
	b.s.spent += b.s.cost[b.region]
	over := b.s.spent > b.s.budget
	b.s.mu.Unlock()
	if over {
		b.s.cancel()
		return nil, ctx.Err()
	}
	return b.fakeEC2.DescribeSecurityGroups(ctx, in, opts...)
}

func (s *budgetedSweeps) collector() *Collector {
	return &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		region := cfg["region"]
		if region == "base" { // the opt-in status lookup, not a sweep of a region
			return fakeRegion(), region, nil
		}
		s.mu.Lock()
		s.order = append(s.order, region)
		s.mu.Unlock()
		return budgetEC2{fakeEC2: fakeRegion(), s: s, region: region}, region, nil
	}}
}

// sweep runs one sweep and returns the scopes it read in full.
func (s *budgetedSweeps) sweep(t *testing.T, c *Collector, regions string) (order, read []string) {
	t.Helper()
	ctx := newExpiringCtx(t.Context())
	s.mu.Lock()
	s.order, s.spent, s.cancel = nil, 0, ctx.expire
	s.mu.Unlock()
	cfg := map[string]string{"region": "base", "regions": regions, collect.ScopeReadsConfigKey: collect.EncodeScopeReads(s.reads)}
	res, err := c.Collect(ctx, cfg)
	require.NoError(t, err)
	s.n++
	if s.reads == nil {
		s.reads = map[string]time.Time{}
	}
	for _, scope := range res.ReadScopes {
		s.reads[scope] = time.Unix(int64(s.n), 0)
	}
	return s.order, res.ReadScopes
}

// The next sweep starts with the scopes read least recently, and a scope never
// read in full goes first.
func TestCollect_NextSweepStartsWithTheLeastRecentlyRead(t *testing.T) {
	s := &budgetedSweeps{cost: map[string]float64{"r1": 1, "r2": 1, "r3": 1}, budget: 1.5}
	c := s.collector()

	order, read := s.sweep(t, c, "r1,r2,r3")
	require.Equal(t, []string{"r1", "r2"}, order, "the first sweep is cut off in r2")
	require.Equal(t, []string{"r1"}, read)

	order, read = s.sweep(t, c, "r1,r2,r3")
	require.Equal(t, []string{"r2", "r3"}, order, "never-read r2 and r3 lead, in the plain order")
	require.Equal(t, []string{"r2"}, read)

	s.budget = 10
	order, _ = s.sweep(t, c, "r1,r2,r3")
	require.Equal(t, []string{"r3", "r1", "r2"}, order, "then least recently read first")
}

// Five equal scopes and a budget for two and a half: an order of "never
// started, then the one cut midway, then the rest" settles into a two-sweep
// cycle that cuts the same scope every time and never reads it. Least recently
// read first reads every scope within ceil(5/2)+1 sweeps.
func TestCollect_EqualScopesHalfBudgetReadsEveryScope(t *testing.T) {
	regions := []string{"a", "b", "c", "d", "e"}
	s := &budgetedSweeps{cost: map[string]float64{}, budget: 2.5}
	for _, r := range regions {
		s.cost[r] = 1
	}
	c := s.collector()

	readBy := map[string]int{}
	for sweep := 1; sweep <= 8; sweep++ {
		_, read := s.sweep(t, c, "a,b,c,d,e")
		for _, r := range read {
			if _, ok := readBy[r]; !ok {
				readBy[r] = sweep
			}
		}
	}
	for _, r := range regions {
		require.Contains(t, readBy, r, "%s never read in full", r)
		require.LessOrEqual(t, readBy[r], 4, "%s first read in sweep %d", r, readBy[r])
	}
}

// simulateSweeps plays sweeps with fixed per-scope costs against a budget, in
// sweepScopes order: a scope is read in full when it fits in what is left, the
// first that does not is cut, and the rest never start. It returns, per
// scope, the sweeps that read it.
func simulateSweeps(scopes []string, cost map[string]int, budget, sweeps int) map[string][]int {
	reads := map[string]time.Time{}
	readIn := map[string][]int{}
	for sweep := 1; sweep <= sweeps; sweep++ {
		cfg := map[string]string{collect.ScopeReadsConfigKey: collect.EncodeScopeReads(reads)}
		spent := 0
		for _, scope := range sweepScopes(cfg, scopes, false) {
			spent += cost[scope]
			if spent > budget {
				break
			}
			reads[scope] = time.Unix(int64(sweep), 0)
			readIn[scope] = append(readIn[scope], sweep)
		}
	}
	return readIn
}

// Across random fixed costs, every scope is read in full within
// ceil(N/k)+1 sweeps of its last read (or of the start), k being how many
// scopes any sweep is sure to fit.
func TestSweepScopes_EveryScopeReadInTurn(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for trial := range 500 {
		n := 2 + rng.IntN(24)
		scopes := make([]string, n)
		cost := map[string]int{}
		maxCost, total := 0, 0
		for i := range scopes {
			scopes[i] = fmt.Sprintf("s%02d", i)
			cost[scopes[i]] = 1 + rng.IntN(10)
			maxCost = max(maxCost, cost[scopes[i]])
			total += cost[scopes[i]]
		}
		budget := maxCost + rng.IntN(total)
		k := budget / maxCost
		bound := (n+k-1)/k + 1
		const sweeps = 60
		readIn := simulateSweeps(scopes, cost, budget, sweeps)
		for _, s := range scopes {
			last := 0
			for _, sweep := range readIn[s] {
				require.LessOrEqual(t, sweep-last, bound,
					"trial %d: %s (cost %d) waited %d sweeps, bound %d (n=%d budget=%d)", trial, s, cost[s], sweep-last, bound, n, budget)
				last = sweep
			}
			require.Less(t, sweeps-last, bound,
				"trial %d: %s (cost %d) unread since sweep %d of %d, bound %d (n=%d budget=%d)", trial, s, cost[s], last, sweeps, bound, n, budget)
		}
	}
}

func TestSweepScopes(t *testing.T) {
	regions := []string{"a", "b", "c", "d"}
	at := func(sec int64) time.Time { return time.Unix(sec, 0) }
	tests := []struct {
		name       string
		reads      map[string]time.Time
		withGlobal bool
		want       []string
	}{
		{"plain order, global services last", nil, true, []string{"a", "b", "c", "d", globalServicesScope}},
		{"no global services without credentials", nil, false, []string{"a", "b", "c", "d"}},
		{"never read first, then oldest", map[string]time.Time{"a": at(3), "b": at(1), "d": at(2)}, false, []string{"c", "b", "d", "a"}},
		{"ties keep the plain order", map[string]time.Time{"a": at(5), "b": at(5), "c": at(5), "d": at(5)}, false, regions},
		{"global services by their own read", map[string]time.Time{"a": at(2), "b": at(2), "c": at(2), "d": at(2), globalServicesScope: at(1)}, true, []string{globalServicesScope, "a", "b", "c", "d"}},
		{"a read of a scope this sweep lacks is ignored", map[string]time.Time{"gone": at(1), "a": at(2)}, false, []string{"b", "c", "d", "a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := map[string]string{collect.ScopeReadsConfigKey: collect.EncodeScopeReads(tt.reads)}
			require.Equal(t, tt.want, sweepScopes(cfg, regions, tt.withGlobal))
		})
	}
}

// A sync a change probe asked for reads the changed scopes first, even ones
// read more recently than the rest.
func TestSweepScopes_ChangedScopesLead(t *testing.T) {
	at := func(sec int64) time.Time { return time.Unix(sec, 0) }
	cfg := map[string]string{
		collect.ScopeReadsConfigKey:     collect.EncodeScopeReads(map[string]time.Time{"a": at(1), "b": at(2), "c": at(9), globalServicesScope: at(8)}),
		collect.PriorityScopesConfigKey: "c," + globalServicesScope,
	}
	require.Equal(t, []string{globalServicesScope, "c", "a", "b"}, sweepScopes(cfg, []string{"a", "b", "c"}, true))
}
