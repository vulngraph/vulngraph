package correctness

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/belief"
)

// memRepo is an in-memory Repo.
type memRepo struct {
	mu      sync.Mutex
	reports map[string]Report
	cases   map[string]TruthCase
	order   []string
	version string
	runs    int
}

func newMemRepo() *memRepo {
	return &memRepo{reports: map[string]Report{}, cases: map[string]TruthCase{}}
}

func (m *memRepo) InsertReport(_ context.Context, r Report, now time.Time, maxPerReporter, maxOpen int) (Report, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mine, all := 0, 0
	for _, x := range m.reports {
		if x.Status == StatusReported || x.Status == StatusVerifying {
			all++
			if x.ReporterUserID == r.ReporterUserID {
				mine++
			}
		}
	}
	if mine >= maxPerReporter || all >= maxOpen {
		return Report{}, ErrTooMany
	}
	r.Status, r.CreatedAt, r.UpdatedAt = StatusReported, now, now
	m.reports[r.ID] = r
	return r, nil
}

func (m *memRepo) GetReport(_ context.Context, id string) (Report, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.reports[id]
	if !ok {
		return Report{}, ErrNotFound
	}
	return r, nil
}

func (m *memRepo) ListReports(_ context.Context, f ReportFilter) ([]Report, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Report
	for _, r := range m.reports {
		if len(f.Statuses) == 0 || slices.Contains(f.Statuses, r.Status) {
			out = append(out, r)
		}
	}
	if len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (m *memRepo) MoveReport(_ context.Context, mv Move, now time.Time) (Report, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.reports[mv.ID]
	if r.Status != mv.From {
		return Report{}, ErrWrongState
	}
	r.Status, r.StatusNote, r.StatusBy, r.FixProposalID, r.UpdatedAt = mv.To, mv.Note, mv.By, mv.FixProposalID, now
	m.reports[mv.ID] = r
	return r, nil
}

func (m *memRepo) InsertCase(_ context.Context, c TruthCase, now time.Time, maxCases int) (TruthCase, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.cases) >= maxCases {
		return TruthCase{}, ErrTooMany
	}
	for _, x := range m.cases {
		if x.ReportID == c.ReportID {
			return TruthCase{}, ErrWrongState
		}
	}
	c.CreatedAt = now
	m.cases[c.ID] = c
	m.order = append(m.order, c.ID)
	return c, nil
}

func (m *memRepo) CaseForReport(_ context.Context, reportID string) (TruthCase, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.cases {
		if c.ReportID == reportID {
			return c, nil
		}
	}
	return TruthCase{}, ErrNotFound
}

func (m *memRepo) ListCases(_ context.Context, f CaseFilter) ([]TruthCase, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []TruthCase
	for _, id := range m.order {
		c := m.cases[id]
		if (len(f.States) == 0 || slices.Contains(f.States, c.State)) && (len(f.IDs) == 0 || slices.Contains(f.IDs, c.ID)) {
			out = append(out, c)
		}
	}
	if len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (m *memRepo) RecordRun(_ context.Context, id string, o Outcome, now time.Time) (TruthCase, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runs++
	c := m.cases[id]
	r := m.reports[c.ReportID]
	next, rep, reg := NextAfterRun(c.State, r.Status, o.Result)
	c.State, c.LastResult, c.LastObserved, c.LastRunAt = next, o.Result, o.Observed, now
	c.History = AppendRun(c.History, Run{At: now, Result: o.Result})
	r.Status = rep
	if reg {
		r.Regressions++
	}
	m.cases[id], m.reports[r.ID] = c, r
	return c, reg, nil
}

func (m *memRepo) CheckedVersion(context.Context) (string, error) { return m.version, nil }

func (m *memRepo) MarkVersionChecked(_ context.Context, v string, _ time.Time) error {
	m.version = v
	return nil
}

type allowAll struct{}

func (allowAll) Allow(string) (bool, time.Duration) { return true, 0 }

type denyAll struct{}

func (denyAll) Allow(string) (bool, time.Duration) { return false, 3 * time.Second }

func session(role auth.Role) context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: "u-" + string(role), Email: string(role) + "@example.com", Role: role})
}

func agentKey(role auth.Role) context.Context {
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u-owner", Email: "o@example.com", Role: role})
	return auth.ContextWithAPIKey(ctx, auth.APIKeyRecord{ID: "k1", UserID: "u-owner"})
}

// fakeAssets is an AssetReader over a fixed estate.
type fakeAssets struct {
	present  map[string]bool
	tier     string
	blast    asset.BlastRadius
	blastErr error
	edges    []asset.Edge
	err      error
}

func (f *fakeAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	if f.err != nil {
		return asset.Asset{}, f.err
	}
	if !f.present[id] {
		return asset.Asset{}, asset.ErrNotFound
	}
	return asset.Asset{ID: id}, nil
}

func (f *fakeAssets) ExposureAssess(context.Context, asset.Asset) (string, asset.ExposureUnknown, error) {
	return f.tier, "", f.err
}

func (f *fakeAssets) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	return f.blast, f.blastErr
}

func (f *fakeAssets) EdgesOut(context.Context, string, string) ([]asset.Edge, error) {
	return f.edges, f.err
}

type fakeBeliefs struct {
	b   belief.Belief
	err error
}

func (f fakeBeliefs) Get(context.Context, string) (belief.Belief, error) { return f.b, f.err }

type fakeProposals map[string]agentwork.Proposal

func (f fakeProposals) Get(_ context.Context, id string) (agentwork.Proposal, error) {
	p, ok := f[id]
	if !ok {
		return agentwork.Proposal{}, agentwork.ErrNotFound
	}
	return p, nil
}

const codeFixID = "11111111-2222-3333-4444-555555555555"

func newTestService(repo *memRepo, src Sources) *Service {
	return NewService(repo, src).WithLimiters(allowAll{}, allowAll{}).
		WithProposals(fakeProposals{codeFixID: {ID: codeFixID, Kind: agentwork.ProposalCodeFix}})
}

func fileReport(t *testing.T, svc *Service, kind, id string) Report {
	t.Helper()
	r, err := svc.Report(session(auth.RoleViewer), NewReport{
		SubjectKind: kind, SubjectID: id, Claim: "Vulngraph says the load balancer is unreachable",
		Expected: "it is internet-facing: DNS points at it", Links: []string{"https://example.com/evidence"},
	})
	require.NoError(t, err)
	return r
}

func confirm(t *testing.T, svc *Service, id string) {
	t.Helper()
	_, err := svc.Move(session(auth.RoleAdmin), id, StatusConfirmed, "seen live", "")
	require.NoError(t, err)
}

func TestReport_AnySignedInRole(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{})
	r := fileReport(t, svc, SubjectAsset, "lb-1")
	assert.Equal(t, StatusReported, r.Status)
	assert.Equal(t, ByPerson, r.ReporterKind)
	assert.Equal(t, "viewer@example.com", r.Reporter)

	byAgent, err := svc.Report(agentKey(auth.RoleViewer), NewReport{SubjectKind: SubjectFinding, SubjectID: "f-1", Claim: "c", Expected: "e"})
	require.NoError(t, err)
	assert.Equal(t, ByAgent, byAgent.ReporterKind)
	assert.Equal(t, "key:k1", byAgent.Reporter)

	_, err = svc.Report(context.Background(), NewReport{SubjectKind: SubjectFinding, SubjectID: "f-1", Claim: "c", Expected: "e"})
	require.ErrorIs(t, err, ErrForbidden, "no identified caller")

	inventory := auth.ContextWithAPIKey(session(auth.RoleAdmin), auth.APIKeyRecord{ID: "k2", Scope: auth.ScopeInventory})
	_, err = svc.Report(inventory, NewReport{SubjectKind: SubjectFinding, SubjectID: "f-1", Claim: "c", Expected: "e"})
	require.ErrorIs(t, err, ErrForbidden, "an inventory key")
}

func TestReport_RefusesBadInput(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{})
	for name, in := range map[string]NewReport{
		"no claim":        {SubjectKind: SubjectAsset, SubjectID: "a", Expected: "e"},
		"no expected":     {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c"},
		"bad kind":        {SubjectKind: "account", SubjectID: "a", Claim: "c", Expected: "e"},
		"bad edge":        {SubjectKind: SubjectEdge, SubjectID: "a|b", Claim: "c", Expected: "e"},
		"a file link":     {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e", Links: []string{"file:///etc/passwd"}},
		"a relative link": {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e", Links: []string{"/x"}},
		"too many links":  {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e", Links: make([]string, MaxLinks+1)},
		"NUL in evidence": {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e", Evidence: "a\x00b"},
	} {
		_, err := svc.Report(session(auth.RoleViewer), in)
		assert.ErrorIsf(t, err, ErrInvalid, name)
	}
}

func TestReport_RateLimitedAndUnlimitedRefused(t *testing.T) {
	in := NewReport{SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e"}
	_, err := NewService(newMemRepo(), Sources{}).WithLimiters(denyAll{}, allowAll{}).Report(session(auth.RoleViewer), in)
	require.ErrorIs(t, err, ErrRateLimited)
	_, err = NewService(newMemRepo(), Sources{}).Report(session(auth.RoleViewer), in)
	require.ErrorIs(t, err, ErrRateLimited, "an unwired limiter refuses, never runs unlimited")
}

func TestReport_CapsOpenReportsPerReporter(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{})
	for range MaxOpenReportsPerReporter {
		fileReport(t, svc, SubjectAsset, "a")
	}
	_, err := svc.Report(session(auth.RoleViewer), NewReport{SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e"})
	require.ErrorIs(t, err, ErrTooMany)
}

func TestMoveAndPin_AdminOnly(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{})
	r := fileReport(t, svc, SubjectAsset, "lb-1")
	for _, ctx := range []context.Context{session(auth.RoleViewer), session(auth.RoleAnalyst), agentKey(auth.RoleAnalyst)} {
		_, err := svc.Move(ctx, r.ID, StatusConfirmed, "", "")
		require.ErrorIs(t, err, ErrForbidden)
		_, err = svc.Pin(ctx, NewTruthCase{ReportID: r.ID, Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
		require.ErrorIs(t, err, ErrForbidden)
	}
	assert.Equal(t, StatusReported, repo.reports[r.ID].Status)
	assert.Empty(t, repo.cases)

	_, err := svc.Move(agentKey(auth.RoleAdmin), r.ID, StatusVerifying, "checking live", "")
	require.NoError(t, err, "an admin agent moves a report")
}

func TestMove_Lifecycle(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{})
	admin := session(auth.RoleAdmin)
	r := fileReport(t, svc, SubjectAsset, "lb-1")

	_, err := svc.Move(admin, r.ID, StatusPassing, "", "")
	require.ErrorIs(t, err, ErrWrongState, "passing is never set by hand")
	_, err = svc.Move(admin, r.ID, StatusFixProposed, "", codeFixID)
	require.ErrorIs(t, err, ErrWrongState, "a report is confirmed before a fix is proposed")

	confirm(t, svc, r.ID)
	_, err = svc.Move(admin, r.ID, StatusFixProposed, "", "")
	require.ErrorIs(t, err, ErrInvalid, "fix_proposed names the code fix")
	_, err = svc.Move(admin, r.ID, StatusFixProposed, "", "99999999-2222-3333-4444-555555555555")
	require.ErrorIs(t, err, ErrInvalid, "the proposal must exist")
	moved, err := svc.Move(admin, r.ID, StatusFixProposed, "PR opened", codeFixID)
	require.NoError(t, err)
	assert.Equal(t, codeFixID, moved.FixProposalID)
	_, err = svc.Move(admin, r.ID, StatusFixedPendingDeploy, "", codeFixID)
	require.ErrorIs(t, err, ErrInvalid, "fix_proposal_id is only taken with fix_proposed")
	moved, err = svc.Move(admin, r.ID, StatusFixedPendingDeploy, "merged", "")
	require.NoError(t, err)
	assert.Equal(t, codeFixID, moved.FixProposalID, "the linked fix is kept")
}

func TestMove_RefusesACloudActionProposal(t *testing.T) {
	cloud := "aaaaaaaa-2222-3333-4444-555555555555"
	svc := NewService(newMemRepo(), Sources{}).WithLimiters(allowAll{}, allowAll{}).
		WithProposals(fakeProposals{cloud: {ID: cloud, Kind: agentwork.ProposalCloudAction}})
	r := fileReport(t, svc, SubjectAsset, "lb-1")
	confirm(t, svc, r.ID)
	_, err := svc.Move(session(auth.RoleAdmin), r.ID, StatusFixProposed, "", cloud)
	require.ErrorIs(t, err, ErrInvalid)
}

func TestPin_Checks(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{})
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
	edge, err := svc.Pin(admin, NewTruthCase{ReportID: other.ID, Probe: "edge_present", Field: "present", Predicate: PredEquals, Expected: true, SubjectID: "dns-1|resolves_to|lb-1"})
	require.NoError(t, err, "a case may read a subject other than the report's, of the probe's kind")
	assert.Equal(t, SubjectEdge, edge.SubjectKind)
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
	assets := &fakeAssets{present: map[string]bool{"lb-1": true}, tier: "internet"}
	svc := newTestService(repo, Sources{Assets: assets})
	c := pinned(t, svc, NewTruthCase{Probe: "asset_exposure_tier", Field: "exposure_tier", Predicate: PredEquals, Expected: "internet"})

	sum, err := svc.RecheckAll(context.Background(), "v1")
	require.NoError(t, err)
	assert.Equal(t, Summary{Total: 1, Pass: 1}, sum)
	assert.Equal(t, CasePassing, repo.cases[c.ID].State)
	assert.Equal(t, StatusPassing, repo.reports[c.ReportID].Status)
	assert.Equal(t, "v1", repo.version)

	assets.tier = "internal"
	sum, err = svc.RecheckAll(context.Background(), "v2")
	require.NoError(t, err)
	assert.Equal(t, 1, sum.Fail)
	assert.Equal(t, []string{c.ID}, sum.Regressed)
	assert.Equal(t, 1, sum.RegressedCount)
	assert.Equal(t, CaseRegressed, repo.cases[c.ID].State)
	assert.Equal(t, StatusConfirmed, repo.reports[c.ReportID].Status, "a regression goes back to confirmed")
	assert.Equal(t, 1, repo.reports[c.ReportID].Regressions)
}

func TestRecheckAll_UnknownNeverPassesOrRegresses(t *testing.T) {
	repo := newMemRepo()
	assets := &fakeAssets{present: map[string]bool{"lb-1": true}, tier: "internet"}
	svc := newTestService(repo, Sources{Assets: assets})
	c := pinned(t, svc, NewTruthCase{Probe: "asset_exposure_tier", Field: "exposure_tier", Predicate: PredNotEquals, Expected: "none"})

	assets.err = errors.New("clickhouse: connection refused")
	sum, err := svc.RecheckAll(context.Background(), "v1")
	require.NoError(t, err)
	assert.Equal(t, 1, sum.Unknown)
	assert.Equal(t, CasePending, repo.cases[c.ID].State, "a failed read is not a pass")
	assert.Equal(t, StatusFixedPendingDeploy, repo.reports[c.ReportID].Status)

	assets.err = nil
	_, err = svc.RecheckAll(context.Background(), "v1")
	require.NoError(t, err)
	require.Equal(t, CasePassing, repo.cases[c.ID].State)

	assets.tier = asset.ExposureTierUnknown
	sum, err = svc.RecheckAll(context.Background(), "v1")
	require.NoError(t, err)
	assert.Equal(t, 1, sum.Unknown, "the tier unknown is not 'not none'")
	assert.Equal(t, CasePassing, repo.cases[c.ID].State, "unknown does not regress a passing case")
	assert.Equal(t, ResultUnknown, repo.cases[c.ID].LastResult)
}

func TestRecheckAll_UnwiredSourceIsUnknown(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{})
	pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: false})
	sum, err := svc.RecheckAll(context.Background(), "v1")
	require.NoError(t, err)
	assert.Equal(t, 1, sum.Unknown)
}

func TestRecheckNow_RecordsNothing(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{Assets: &fakeAssets{present: map[string]bool{}}})
	c := pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: false})

	out, err := svc.RecheckNow(session(auth.RoleViewer), nil, 0)
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.Equal(t, ResultPass, out[0].Result)
	assert.Zero(t, repo.runs, "re-checking now records nothing")
	assert.Equal(t, CasePending, repo.cases[c.ID].State)
	assert.Empty(t, repo.version)

	_, err = svc.RecheckNow(session(auth.RoleViewer), []string{"not-an-id"}, 0)
	require.ErrorIs(t, err, ErrInvalid)
	_, err = NewService(repo, Sources{}).WithLimiters(allowAll{}, denyAll{}).RecheckNow(session(auth.RoleViewer), nil, 0)
	require.ErrorIs(t, err, ErrRateLimited)
}

func TestProbes(t *testing.T) {
	assets := &fakeAssets{
		present: map[string]bool{"lb-1": true},
		tier:    "internet",
		blast:   asset.BlastRadius{Assets: []asset.Asset{{ID: "lb-1"}, {ID: "tg-1"}, {ID: "i-1"}}, SeedID: "lb-1"},
		edges:   []asset.Edge{{SrcID: "dns-1", DstID: "lb-1", EdgeType: "resolves_to"}},
	}
	src := Sources{Assets: assets, Beliefs: fakeBeliefs{b: belief.Belief{Claim: "real", Status: belief.StatusConfirmed}}}
	for _, tc := range []struct {
		probe, subject, field string
		want                  Observation
	}{
		{"asset_present", "lb-1", "present", known(true)},
		{"asset_present", "gone-1", "present", known(false)},
		{"asset_exposure_tier", "lb-1", "exposure_tier", known("internet")},
		{"asset_blast_radius", "lb-1", "blast_radius_known", known(true)},
		{"edge_present", "dns-1|resolves_to|lb-1", "present", known(true)},
		{"edge_present", "dns-1|resolves_to|lb-2", "present", known(false)},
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

	assets.blastErr = &asset.BlastUnwalkableError{Type: "dns_record", Why: "no walk leaves a DNS record"}
	got, err = observe(context.Background(), src, TruthCase{Probe: "asset_blast_radius", SubjectID: "lb-1", Field: "blast_radius"})
	require.NoError(t, err)
	assert.False(t, got.Known, "an unmeasured blast radius is unknown, never 0")

	assets.blastErr = errors.New("walk failed")
	_, err = observe(context.Background(), src, TruthCase{Probe: "asset_blast_radius", SubjectID: "lb-1", Field: "blast_radius"})
	require.Error(t, err, "a failed walk is a failed read")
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
