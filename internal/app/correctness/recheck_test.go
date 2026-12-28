package correctness

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/belief"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// estate is a small inventory every pinning test reads from.
func estate() *fakeAssets {
	return &fakeAssets{
		present:  map[string]bool{"lb-1": true, "dns-1": true, "tg-1": true},
		tier:     "internet",
		blast:    asset.BlastRadius{SeedID: "lb-1", Assets: []asset.Asset{{ID: "lb-1"}, {ID: "tg-1"}}},
		edges:    []asset.Edge{{SrcID: "dns-1", DstID: "lb-1", EdgeType: "dns_points_to"}},
		accounts: map[string]string{"lb-1": "111111111111", "dns-1": "111111111111", "tg-1": "222222222222"},
	}
}

// fakeConnectors is two AWS connectors, one per account, whose latest syncs
// completed in full a minute ago.
type fakeConnectors struct {
	conns    []connector.Connector
	accounts map[string]string
}

func syncedConnectors() *fakeConnectors {
	at := time.Now().Add(-time.Minute)
	ok := func(id string) connector.Connector {
		return connector.Connector{ID: id, Type: connector.TypeAWS, Enabled: true, SyncStatus: connector.SyncOK, LastSyncedAt: &at, LastSuccessAt: &at}
	}
	return &fakeConnectors{
		conns:    []connector.Connector{ok("c-a"), ok("c-b")},
		accounts: map[string]string{"c-a": "111111111111", "c-b": "222222222222"},
	}
}

func (f *fakeConnectors) List(context.Context, bool) ([]connector.Connector, error) {
	return f.conns, nil
}

func (f *fakeConnectors) AccountsByConnector(context.Context) (map[string]string, error) {
	return f.accounts, nil
}

func TestPin_Checks(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{Assets: estate()})
	admin := session(auth.RoleAdmin)
	r := fileReport(t, svc, SubjectAsset, "lb-1")
	pin := NewTruthCase{ReportID: r.ID, Probe: "asset_exposure_tier", Field: "exposure_tier", Predicate: PredEquals, Expected: "internet"}

	_, err := svc.Pin(admin, pin)
	require.ErrorIs(t, err, ErrWrongState, "an unconfirmed report is not pinned")
	confirm(t, svc, r.ID)

	for name, bad := range map[string]NewTruthCase{
		"unknown probe":      {ReportID: r.ID, Probe: "run_sql", Field: "x", Predicate: PredEquals, Expected: "x"},
		"field not answered": {ReportID: r.ID, Probe: "asset_exposure_tier", Field: "owner", Predicate: PredEquals, Expected: "x"},
		"no field":           {ReportID: r.ID, Probe: "asset_exposure_tier", Predicate: PredEquals, Expected: "x"},
		"bad predicate":      {ReportID: r.ID, Probe: "asset_exposure_tier", Field: "exposure_tier", Predicate: "like", Expected: "x"},
		"bad expected":       {ReportID: r.ID, Probe: "asset_blast_radius", Field: "blast_radius", Predicate: PredAtLeast, Expected: "many"},
		"kind mismatch":      {ReportID: r.ID, Probe: "belief_claim", Field: "claim", Predicate: PredEquals, Expected: "x"},
		"bad edge subject":   {ReportID: r.ID, Probe: "edge_present", Field: "present", Predicate: PredEquals, Expected: true, SubjectID: "dns-1"},
		"unregistered edge":  {ReportID: r.ID, Probe: "edge_present", Field: "present", Predicate: PredEquals, Expected: false, SubjectID: "dns-1|dns_pointz_to|lb-1"},
		"empty path part":    {ReportID: r.ID, Probe: "finding_context", Field: "exposure..tier", Predicate: PredEquals, Expected: true, SubjectID: "f-1"},
	} {
		_, err := svc.Pin(admin, bad)
		assert.ErrorIsf(t, err, ErrInvalid, name)
	}

	c, err := svc.Pin(admin, pin)
	require.NoError(t, err)
	assert.Equal(t, CasePending, c.State)
	assert.Equal(t, "lb-1", c.SubjectID)
	_, err = svc.Pin(admin, pin)
	require.ErrorIs(t, err, ErrWrongState, "one truth case per report")

	other := fileReport(t, svc, SubjectAsset, "lb-1")
	confirm(t, svc, other.ID)
	edge, err := svc.Pin(admin, NewTruthCase{ReportID: other.ID, Probe: "edge_present", Field: "present", Predicate: PredEquals, Expected: true, SubjectID: "dns-1|dns_points_to|lb-1"})
	require.NoError(t, err, "a case may read a subject other than the report's, of the probe's kind")
	assert.Equal(t, SubjectEdge, edge.SubjectKind)
}

// A field the probe's read does not carry (a typo, a renamed key, an omitted
// zero value) is refused at pin time after one live read, and so is a pin
// whose read fails.
func TestPin_RefusesAFieldTheLiveReadLacks(t *testing.T) {
	fc := findingCtxWithTitle("Public load balancer")
	svc := newTestService(newMemRepo(), Sources{Findings: fakeFindingCtx{fc: fc}})
	admin := session(auth.RoleAdmin)
	r := fileReport(t, svc, SubjectFinding, "f-1")
	confirm(t, svc, r.ID)

	_, err := svc.Pin(admin, NewTruthCase{ReportID: r.ID, Probe: "finding_context", Field: "titel", Predicate: PredIsUnknown})
	require.ErrorIs(t, err, ErrInvalid, "a mistyped path is never pinned, so it can never pass is_unknown")

	unwired := newTestService(newMemRepo(), Sources{})
	r2 := fileReport(t, unwired, SubjectAsset, "lb-1")
	confirm(t, unwired, r2.ID)
	_, err = unwired.Pin(admin, NewTruthCase{ReportID: r2.ID, Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	require.ErrorIs(t, err, ErrInvalid, "a field that cannot be read now cannot be checked")

	_, err = svc.Pin(admin, NewTruthCase{ReportID: r.ID, Probe: "finding_context", Field: "title", Predicate: PredEquals, Expected: "Public load balancer"})
	require.NoError(t, err)
}

func TestUnpin_AdminOnlyAndFreesTheCap(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{Assets: estate()})
	c := pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	require.ErrorIs(t, svc.Unpin(session(auth.RoleViewer), c.ID), ErrForbidden)
	require.NoError(t, svc.Unpin(session(auth.RoleAdmin), c.ID))
	assert.Empty(t, repo.cases)
	require.ErrorIs(t, svc.Unpin(session(auth.RoleAdmin), c.ID), ErrNotFound)
	assert.Equal(t, StatusFixedPendingDeploy, repo.reports[c.ReportID].Status, "the report keeps its status")
}

// pinned files, confirms and pins a report on an asset subject.
func pinned(t *testing.T, svc *Service, nc NewTruthCase) TruthCase {
	t.Helper()
	r := fileReport(t, svc, SubjectAsset, "lb-1")
	confirm(t, svc, r.ID)
	_, err := svc.Move(session(auth.RoleAdmin), r.ID, StatusFixedPendingDeploy, "", "")
	require.NoError(t, err)
	nc.ReportID = r.ID
	c, err := svc.Pin(session(auth.RoleAdmin), nc)
	require.NoError(t, err)
	return c
}

func TestRecheckAll_PassThenRegress(t *testing.T) {
	repo := newMemRepo()
	assets := estate()
	svc := newTestService(repo, Sources{Assets: assets})
	c := pinned(t, svc, NewTruthCase{Probe: "asset_exposure_tier", Field: "exposure_tier", Predicate: PredEquals, Expected: "internet"})

	sum, err := svc.RecheckAll(context.Background())
	require.NoError(t, err)
	assert.Equal(t, Summary{Total: 1, Pass: 1}, sum)
	assert.Equal(t, CasePassing, repo.cases[c.ID].State)
	assert.False(t, repo.cases[c.ID].LastPassAt.IsZero())
	assert.Equal(t, StatusPassing, repo.reports[c.ReportID].Status)
	assert.Empty(t, repo.version, "a run does not record the version; the job does, after a correlation")

	assets.tier = "internal"
	sum, err = svc.RecheckAll(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, sum.Fail)
	assert.Equal(t, []string{c.ID}, sum.Regressed)
	assert.Equal(t, CaseRegressed, repo.cases[c.ID].State)
	assert.Equal(t, StatusConfirmed, repo.reports[c.ReportID].Status, "a regression goes back to confirmed")
	assert.Equal(t, 1, repo.reports[c.ReportID].Regressions)
}

func TestRecheckAll_UnknownNeverPassesOrRegresses(t *testing.T) {
	repo := newMemRepo()
	assets := estate()
	svc := newTestService(repo, Sources{Assets: assets})
	c := pinned(t, svc, NewTruthCase{Probe: "asset_exposure_tier", Field: "exposure_tier", Predicate: PredNotEquals, Expected: "none"})

	assets.err = errors.New("clickhouse: connection refused")
	sum, err := svc.RecheckAll(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, sum.Unknown)
	assert.Equal(t, CasePending, repo.cases[c.ID].State, "a failed read is not a pass")

	assets.err = nil
	_, err = svc.RecheckAll(context.Background())
	require.NoError(t, err)
	require.Equal(t, CasePassing, repo.cases[c.ID].State)
	assert.False(t, repo.cases[c.ID].Stale())

	assets.tier = asset.ExposureTierUnknown
	for range StaleAfterUnknowns {
		sum, err = svc.RecheckAll(context.Background())
		require.NoError(t, err)
		assert.Equal(t, 1, sum.Unknown, "the tier unknown is not 'not none'")
	}
	got := repo.cases[c.ID]
	assert.Equal(t, CasePassing, got.State, "unknown does not regress a passing case")
	assert.True(t, got.Stale(), "three unknowns in a row make a passing case stale")
	assert.Equal(t, true, ToTruthCaseResponse(got).Stale)
	require.NotNil(t, ToTruthCaseResponse(got).LastPassAt)
}

func TestRecheckAll_UnwiredSourceIsUnknown(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{Assets: estate()})
	pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	svc.src = Sources{}
	sum, err := svc.RecheckAll(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, sum.Unknown)
}

// Each outcome is recorded as it completes; once the time budget is spent no
// new probe starts, and the cases left are skipped, not recorded.
func TestRecheckAll_BudgetSkipsTheRestAndKeepsWhatItRead(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{Assets: estate()})
	for range 3 {
		pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	}
	var calls atomic.Int64
	start := time.Now()
	svc.now = func() time.Time {
		// The deadline and the first probe read the start; every later check is past the budget.
		if calls.Add(1) <= 2 {
			return start
		}
		return start.Add(time.Hour)
	}
	sum, err := svc.RecheckAll(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, sum.Total)
	assert.Equal(t, 2, sum.Skipped)
	assert.Equal(t, 1, repo.runs, "the case that ran is recorded, the skipped ones are not")
}

// A subject read by several cases in one run is read once.
func TestRecheckAll_ReadsEachSubjectOncePerRun(t *testing.T) {
	repo := newMemRepo()
	assets := estate()
	svc := newTestService(repo, Sources{Assets: assets})
	for range 3 {
		pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	}
	assets.reads.Store(0)
	_, err := svc.RecheckAll(context.Background())
	require.NoError(t, err)
	assert.EqualValues(t, 1, assets.reads.Load())
}

func TestRecheckNow_RecordsNothingAndChargesPerCase(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{Assets: estate()})
	c := pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})

	out, err := svc.RecheckNow(session(auth.RoleViewer), nil, 0)
	require.NoError(t, err)
	require.Len(t, out.Outcomes, 2)
	assert.Equal(t, ResultPass, out.Outcomes[0].Result)
	assert.Zero(t, repo.runs, "re-checking now records nothing")
	assert.Equal(t, CasePending, repo.cases[c.ID].State)

	_, err = svc.RecheckNow(session(auth.RoleViewer), []string{"not-an-id"}, 0)
	require.ErrorIs(t, err, ErrInvalid)
	ids := make([]string, MaxRecheckNow+1)
	for i := range ids {
		ids[i] = c.ID
	}
	_, err = svc.RecheckNow(session(auth.RoleViewer), ids, 0)
	require.ErrorIs(t, err, ErrInvalid, "at most MaxRecheckNow cases a call")

	one := &countingLimiter{allow: 1}
	_, err = NewService(repo, Sources{Assets: estate()}).WithLimiters(allowAll{}, one).RecheckNow(session(auth.RoleViewer), nil, 0)
	require.ErrorIs(t, err, ErrRateLimited, "two cases cost two tokens")
	var rl *RateLimitError
	require.ErrorAs(t, err, &rl)
	assert.Equal(t, 3, rl.RetryAfter())
}

func TestRecheckNow_ReportsTotalAndTruncation(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{Assets: estate()})
	a := pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	b := pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	for _, tc := range []struct {
		name                   string
		ids                    []string
		limit, total, returned int
		truncated              bool
	}{
		{"limited", nil, 1, 3, 1, true},
		{"exact", nil, 3, 3, 3, false},
		{"filtered", []string{a.ID, b.ID}, 1, 2, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := svc.RecheckNow(session(auth.RoleViewer), tc.ids, tc.limit)
			require.NoError(t, err)
			require.Equal(t, tc.total, result.TotalCases)
			require.Equal(t, tc.truncated, result.Truncated)
			require.Len(t, result.Outcomes, tc.returned)
		})
	}
}

// countingLimiter admits allow calls, then refuses.
type countingLimiter struct{ allow, n int }

func (l *countingLimiter) Allow(string) (bool, time.Duration) {
	l.n++
	return l.n <= l.allow, 3 * time.Second
}

func TestProbes(t *testing.T) {
	assets := estate()
	assets.blast = asset.BlastRadius{Assets: []asset.Asset{{ID: "lb-1"}, {ID: "tg-1"}, {ID: "i-1"}}, SeedID: "lb-1"}
	src := Sources{Assets: assets, Connectors: syncedConnectors(), Beliefs: fakeBeliefs{b: belief.Belief{Claim: "real", Status: belief.StatusConfirmed}}}
	for _, tc := range []struct {
		probe, subject, field string
		want                  Observation
	}{
		{"asset_present", "lb-1", "present", known(true)},
		{"asset_present", "gone-1", "present", known(false)},
		{"asset_exposure_tier", "lb-1", "exposure_tier", known("internet")},
		{"asset_blast_radius", "lb-1", "blast_radius_known", known(true)},
		{"edge_present", "dns-1|dns_points_to|lb-1", "present", known(true)},
		{"edge_present", "dns-1|dns_points_to|tg-1", "present", known(false)},
		{"belief_claim", "f-1", "claim", known("real")},
		{"belief_claim", "f-1", "present", known(true)},
	} {
		t.Run(tc.probe+" "+tc.subject, func(t *testing.T) {
			got, err := observe(context.Background(), src, TruthCase{Probe: tc.probe, SubjectID: tc.subject, Field: tc.field})
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	got, err := observe(context.Background(), Sources{Beliefs: fakeBeliefs{err: belief.ErrNotFound}}, TruthCase{Probe: "belief_claim", SubjectID: "f-1", Field: "present"})
	require.NoError(t, err)
	assert.Equal(t, known(false), got, "no belief is a measurement: present false")
	got, err = observe(context.Background(), Sources{Beliefs: fakeBeliefs{err: belief.ErrNotFound}}, TruthCase{Probe: "belief_claim", SubjectID: "f-1", Field: "claim"})
	require.NoError(t, err)
	assert.True(t, got.Absent, "no belief has no claim to observe")

	assets.blastErr = &asset.BlastUnwalkableError{Type: "dns_record", Why: "no walk leaves a DNS record"}
	got, err = observe(context.Background(), src, TruthCase{Probe: "asset_blast_radius", SubjectID: "lb-1", Field: "blast_radius"})
	require.NoError(t, err)
	assert.False(t, got.Known, "an unmeasured blast radius is unknown, never 0")
	assert.False(t, got.Absent)

	assets.blastErr = errors.New("walk failed")
	_, err = observe(context.Background(), src, TruthCase{Probe: "asset_blast_radius", SubjectID: "lb-1", Field: "blast_radius"})
	require.Error(t, err, "a failed walk is a failed read")
}

// edge_present reads false only when the absence was observed: both endpoints
// in the inventory and collected within the edge freshness window, and a full
// correlation sweep current. Anything else is unknown, never "absent".
func TestEdgePresent_AbsenceMustBeObserved(t *testing.T) {
	missing := TruthCase{Probe: "edge_present", SubjectID: "dns-1|dns_points_to|tg-1", Field: "present", Predicate: PredEquals, Expected: false}
	old := time.Now().Add(-72 * time.Hour)
	for name, mutate := range map[string]func(a *fakeAssets, c *fakeConnectors){
		"source not in inventory":          func(a *fakeAssets, _ *fakeConnectors) { delete(a.present, "dns-1") },
		"target not in inventory":          func(a *fakeAssets, _ *fakeConnectors) { delete(a.present, "tg-1") },
		"an endpoint maps to no connector": func(a *fakeAssets, _ *fakeConnectors) { delete(a.accounts, "dns-1") },
		"an account no connector reads":    func(a *fakeAssets, _ *fakeConnectors) { a.accounts["tg-1"] = "333333333333" },
		"an account two connectors read":   func(_ *fakeAssets, c *fakeConnectors) { c.accounts["c-c"] = "222222222222" },
		"the latest sync was partial":      func(_ *fakeAssets, c *fakeConnectors) { c.conns[1].PartialStreak = 1 },
		"the latest sync left a note":      func(_ *fakeAssets, c *fakeConnectors) { c.conns[1].SyncError = "sync finished partial" },
		"the latest sync failed":           func(_ *fakeAssets, c *fakeConnectors) { c.conns[0].SyncStatus = connector.SyncError },
		"the latest sync was interrupted":  func(_ *fakeAssets, c *fakeConnectors) { c.conns[0].SyncStatus = connector.SyncInterrupted },
		"no success within the window":     func(_ *fakeAssets, c *fakeConnectors) { c.conns[1].LastSuccessAt, c.conns[1].LastSyncedAt = &old, &old },
		"an attempt after the success":     func(_ *fakeAssets, c *fakeConnectors) { now := time.Now(); c.conns[1].LastSyncedAt = &now },
		"the connector is disabled":        func(_ *fakeAssets, c *fakeConnectors) { c.conns[0].Enabled = false },
		"no correlation sweep current":     func(a *fakeAssets, _ *fakeConnectors) { a.noSweep = true },
	} {
		t.Run(name, func(t *testing.T) {
			assets, conns := estate(), syncedConnectors()
			mutate(assets, conns)
			obs, err := observe(context.Background(), Sources{Assets: assets, Connectors: conns}, missing)
			result, _ := Evaluate(obs, err, missing.Predicate, missing.Expected)
			assert.Equal(t, ResultUnknown, result)
		})
	}
	obs, err := observe(context.Background(), Sources{Assets: estate()}, missing)
	result, _ := Evaluate(obs, err, missing.Predicate, missing.Expected)
	assert.Equal(t, ResultUnknown, result, "with no connector records wired, an absence is never observed")

	obs, err = observe(context.Background(), Sources{Assets: estate(), Connectors: syncedConnectors()}, missing)
	result, _ = Evaluate(obs, err, missing.Predicate, missing.Expected)
	assert.Equal(t, ResultPass, result, "an absence after complete syncs and a current sweep passes present equals false")
}

func TestCheckEdgeType(t *testing.T) {
	require.NoError(t, checkEdgeType("a|dns_points_to|b"))
	require.ErrorIs(t, checkEdgeType("a|points_at|b"), ErrInvalid)
	require.ErrorIs(t, checkEdgeType("a|b"), ErrInvalid)
}

// A read its caller's context cut off is not cached: the next caller reads
// again under its own context. Any other result is read once.
func TestMemoGet_RetriesACancelledRead(t *testing.T) {
	var mu sync.Mutex
	m := map[string]*memoEntry[int]{}
	calls := 0
	read := func(ctx context.Context) (int, error) {
		calls++
		if err := ctx.Err(); err != nil {
			return 0, fmt.Errorf("read: %w", err)
		}
		return 7, nil
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := memoGet(cancelled, &mu, m, "k", read)
	require.ErrorIs(t, err, context.Canceled)
	v, err := memoGet(context.Background(), &mu, m, "k", read)
	require.NoError(t, err)
	assert.Equal(t, 7, v)
	_, _ = memoGet(context.Background(), &mu, m, "k", read)
	assert.Equal(t, 2, calls, "the good read is kept")
}

// panicRepo panics while recording a run.
type panicRepo struct{ *memRepo }

func (panicRepo) RecordRun(context.Context, string, Outcome, time.Time) (TruthCase, bool, error) {
	panic("record boom")
}

// A panic while recording a run is recovered, releases its slot, and makes
// the run fail, so a run that lost a result is never complete.
func TestRecheckAll_APanicWhileRecordingFailsTheRun(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{Assets: estate()})
	for range recheckConcurrency + 1 {
		pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	}
	svc.repo = panicRepo{repo}
	_, err := svc.RecheckAll(context.Background())
	require.ErrorContains(t, err, "recording panicked")
}

// Every probe declares a subject kind, says what it reads, and reads unknown
// when its source is not wired.
func TestEveryProbeIsComplete(t *testing.T) {
	require.NotEmpty(t, Probes())
	for _, p := range Probes() {
		assert.Containsf(t, []string{SubjectFinding, SubjectAsset, SubjectEdge}, p.Subject, p.Name)
		assert.NotEmptyf(t, p.About, p.Name)
		subject := "x"
		if p.Subject == SubjectEdge {
			subject = "a|t|b"
		}
		_, err := observe(context.Background(), Sources{}, TruthCase{Probe: p.Name, SubjectID: subject, Field: "present"})
		assert.ErrorIsf(t, err, errUnwired, "%s with no source", p.Name)
	}
}
