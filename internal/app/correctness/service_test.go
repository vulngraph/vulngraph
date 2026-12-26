package correctness

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/belief"
	"github.com/vulngraph/vulngraph/internal/estatescope"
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
	if o.Result == ResultPass {
		c.LastPassAt = now
	}
	r.Status = rep
	if reg {
		r.Regressions++
	}
	m.cases[id], m.reports[r.ID] = c, r
	return c, reg, nil
}

func (m *memRepo) DeleteCase(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.cases[id]; !ok {
		return ErrNotFound
	}
	delete(m.cases, id)
	m.order = slices.DeleteFunc(m.order, func(x string) bool { return x == id })
	return nil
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
	// accounts maps an asset to its AWS account (none: another provider);
	// noSweep says no full correlation sweep is current.
	accounts map[string]string
	noSweep  bool
	reads    atomic.Int64
}

func (f *fakeAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	if f.err != nil {
		return asset.Asset{}, f.err
	}
	if !f.present[id] {
		return asset.Asset{}, asset.ErrNotFound
	}
	f.reads.Add(1)
	a := asset.Asset{ID: id, LastSeen: time.Now(), Provider: asset.ProviderGitHub}
	if acct, ok := f.accounts[id]; ok {
		a.Provider, a.AccountID = asset.ProviderAWS, acct
	}
	return a, nil
}

func (f *fakeAssets) CorrelationCurrent(context.Context) (bool, error) { return !f.noSweep, nil }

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
		"no claim":               {SubjectKind: SubjectAsset, SubjectID: "a", Expected: "e"},
		"no expected":            {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c"},
		"bad kind":               {SubjectKind: "account", SubjectID: "a", Claim: "c", Expected: "e"},
		"bad edge":               {SubjectKind: SubjectEdge, SubjectID: "a|b", Claim: "c", Expected: "e"},
		"a file link":            {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e", Links: []string{"file:///etc/passwd"}},
		"a relative link":        {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e", Links: []string{"/x"}},
		"too many links":         {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e", Links: make([]string, MaxLinks+1)},
		"NUL in evidence":        {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e", Evidence: "a\x00b"},
		"bidi in claim":          {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "safe\u202edesoxe", Expected: "e"},
		"zero-width in expected": {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "ex\u200bposed"},
		"bidi in evidence":       {SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e", Evidence: "x\u2066y"},
	} {
		_, err := svc.Report(session(auth.RoleViewer), in)
		assert.ErrorIsf(t, err, ErrInvalid, name)
	}
	r := fileReport(t, svc, SubjectAsset, "lb-1")
	_, err := svc.Move(session(auth.RoleAdmin), r.ID, StatusVerifying, "looks \u202efine", "")
	assert.ErrorIs(t, err, ErrInvalid, "a note with a bidi override is refused")
}

// The service refuses an account-limited credential itself, not only the
// MCP tool list.
func TestService_RefusesAnAccountLimitedCredential(t *testing.T) {
	scope, ok := estatescope.New([]string{"123456789012"})
	require.True(t, ok)
	ctx := estatescope.With(session(auth.RoleAdmin), scope)
	svc := newTestService(newMemRepo(), Sources{})
	_, err := svc.Report(ctx, NewReport{SubjectKind: SubjectAsset, SubjectID: "a", Claim: "c", Expected: "e"})
	require.ErrorIs(t, err, ErrForbidden)
	_, _, err = svc.List(ctx, ReportFilter{})
	require.ErrorIs(t, err, ErrForbidden)
	_, err = svc.RecheckNow(ctx, nil, 0)
	require.ErrorIs(t, err, ErrForbidden)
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
