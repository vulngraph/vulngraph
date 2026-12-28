package forget

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ── fakes for TestEvaluate_EnforceScoping ────────────────────────────────────

// fakePopulationReader serves a fixed population read and records every
// ScopeCandidateIDs call it receives, keyed by asset type — the test's proof
// that a non-scoped type's ids are never even fetched, not merely that they
// are fetched and discarded.
type fakePopulationReader struct {
	staleness      []StoredCount
	candidates     map[string][]Candidate
	candidateCalls map[string]int
	// The cutoffs the last calls were made with.
	absentBefore, confirmedBefore, candidatesBefore time.Time
}

func (f *fakePopulationReader) ScopeStaleness(_ context.Context, _ string, _ []string, absentBefore, confirmedBefore time.Time) ([]StoredCount, error) {
	f.absentBefore, f.confirmedBefore = absentBefore, confirmedBefore
	return f.staleness, nil
}

func (f *fakePopulationReader) ScopeCandidateIDs(_ context.Context, _, assetType, _ string, confirmedBefore time.Time, _ int) ([]Candidate, error) {
	if f.candidateCalls == nil {
		f.candidateCalls = map[string]int{}
	}
	f.candidateCalls[assetType]++
	f.candidatesBefore = confirmedBefore
	return f.candidates[assetType], nil
}

// fakeStore records every tombstone actually written, keyed by asset type,
// which is the behaviour under test — not just what Decide() permitted.
type fakeStore struct {
	states           map[ScopeKey]ScopeState
	tombstonesByType map[string]int
	records          []Record
}

func (f *fakeStore) ScopeStates(context.Context, string) (map[ScopeKey]ScopeState, error) {
	return f.states, nil
}

func (f *fakeStore) SaveRecords(_ context.Context, _ string, recs []Record) error {
	f.records = append(f.records, recs...)
	return nil
}

func (f *fakeStore) SaveTombstones(_ context.Context, _ string, ts []Tombstone) (int, error) {
	if f.tombstonesByType == nil {
		f.tombstonesByType = map[string]int{}
	}
	for _, t := range ts {
		f.tombstonesByType[t.AssetType]++
	}
	return len(ts), nil
}

type fakeEdgeHealth struct{}

func (fakeEdgeHealth) EdgeSyncHealth() (bool, []string) { return true, nil }

// verdictCall is one recorded ObserveForgetVerdict invocation.
type verdictCall struct {
	scope, assetType, refusal string
	confirmed, forgettable    int
	enforceScoped             bool
}

type fakeMetrics struct{ verdicts []verdictCall }

func (f *fakeMetrics) ObserveForgetVerdict(_, scope, assetType, refusal string, confirmed, forgettable int, enforceScoped bool) {
	f.verdicts = append(f.verdicts, verdictCall{scope, assetType, refusal, confirmed, forgettable, enforceScoped})
}

func (f *fakeMetrics) ObserveForgetTombstones(string, int) {}

// TestEvaluate_EnforceScoping is the amendment's central
// guarantee: FORGET_ENFORCE_TYPES decides which forgettable type actually gets
// a tombstone WRITTEN, independent of everything Decide() itself computed —
// and has no effect at all outside ModeEnforce.
//
// Both scopes in every case below are individually forgettable (Decide()
// returns Forgettable: 5, RefusalNone for each) — the only thing that varies
// is mode and the allow-list, so a passing case proves the gate under test,
// not a refusal upstream of it doing the work by accident.
func TestEvaluate_EnforceScoping(t *testing.T) {
	sweepAt := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	prevComplete := sweepAt.Add(-3 * time.Hour) // older than ConfirmWindow (2h)

	sgScope := "us-east-1/ec2:security-groups"
	vpcScope := "us-east-1/ec2:vpcs"

	newFixtures := func() (*fakePopulationReader, *fakeStore) {
		pop := &fakePopulationReader{
			staleness: []StoredCount{
				{Region: "us-east-1", Type: "security_group", Stored: 20, Absent: 5, Confirmed: 5},
				{Region: "us-east-1", Type: "vpc", Stored: 20, Absent: 5, Confirmed: 5},
			},
			candidates: map[string][]Candidate{
				"security_group": {{ID: "sg-1", LastSeen: sweepAt.Add(-3 * time.Hour)}},
				"vpc":            {{ID: "vpc-1", LastSeen: sweepAt.Add(-3 * time.Hour)}},
			},
		}
		store := &fakeStore{states: map[ScopeKey]ScopeState{
			{Scope: sgScope, AssetType: "security_group"}: {LastCompleteAt: prevComplete, PrevCompleteAt: prevComplete},
			{Scope: vpcScope, AssetType: "vpc"}:           {LastCompleteAt: prevComplete, PrevCompleteAt: prevComplete},
		}}
		return pop, store
	}

	sweep := Sweep{
		ConnectorID: "conn-1",
		At:          sweepAt,
		Scope: []ScopeEnumeration{
			{Scope: sgScope, Types: []string{"security_group"}, Count: 20},
			{Scope: vpcScope, Types: []string{"vpc"}, Count: 20},
		},
	}

	tests := []struct {
		name             string
		mode             Mode
		enforceTypes     map[string]bool
		wantTombstoned   map[string]int // asset_type -> tombstones written
		wantCandidateHit map[string]int // asset_type -> ScopeCandidateIDs calls
		wantEnforceScope map[string]bool
	}{
		{
			name:             "enforce mode, security_group scoped in, vpc not: only security_group is tombstoned",
			mode:             ModeEnforce,
			enforceTypes:     map[string]bool{"security_group": true},
			wantTombstoned:   map[string]int{"security_group": 1},
			wantCandidateHit: map[string]int{"security_group": 1},
			wantEnforceScope: map[string]bool{"security_group": true, "vpc": false},
		},
		{
			name:             "enforce mode, FORGET_ENFORCE_TYPES unset: fails closed, nothing tombstoned",
			mode:             ModeEnforce,
			enforceTypes:     nil,
			wantTombstoned:   map[string]int{},
			wantCandidateHit: map[string]int{},
			wantEnforceScope: map[string]bool{"security_group": false, "vpc": false},
		},
		{
			name:             "shadow mode: allow-list is purely additive, nothing tombstoned even though both types are listed",
			mode:             ModeShadow,
			enforceTypes:     map[string]bool{"security_group": true, "vpc": true},
			wantTombstoned:   map[string]int{},
			wantCandidateHit: map[string]int{},
			wantEnforceScope: map[string]bool{"security_group": false, "vpc": false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pop, store := newFixtures()
			m := &fakeMetrics{}
			svc := NewService(tt.mode, tt.enforceTypes, pop, store, fakeEdgeHealth{}, m)

			total, err := svc.Evaluate(context.Background(), sweep)
			require.NoError(t, err)
			// The forgettable total is what Decide() permits, unconditionally —
			// it must read the same in every case here, proving the scoping only
			// gates the WRITE, never the decision or its visibility.
			require.Equal(t, 10, total, "forgettable total must not depend on mode or the allow-list")

			for _, typ := range []string{"security_group", "vpc"} {
				require.Equalf(t, tt.wantTombstoned[typ], store.tombstonesByType[typ],
					"tombstones written for %s", typ)
				require.Equalf(t, tt.wantCandidateHit[typ], pop.candidateCalls[typ],
					"ScopeCandidateIDs calls for %s — a non-scoped type's ids must never even be fetched", typ)
			}

			byType := map[string]verdictCall{}
			for _, v := range m.verdicts {
				byType[v.assetType] = v
			}
			require.Len(t, m.verdicts, 2, "both scopes must still be evaluated and published for visibility")
			for typ, wantScoped := range tt.wantEnforceScope {
				v, ok := byType[typ]
				require.Truef(t, ok, "no verdict published for %s", typ)
				require.Equal(t, RefusalNone, v.refusal, "fixture is designed to be unrefused")
				require.Equal(t, 5, v.forgettable,
					"would_forget must stay 5 regardless of enforce scoping — it is not gated by the allow-list")
				require.Equal(t, wantScoped, v.enforceScoped,
					"enforceScoped (would_enforce) must distinguish %s's allow-list membership", typ)
			}
		})
	}
}

// TestIndexCounts_EmptyRegionDoesNotDoubleCount is the guard for a bug found on
// review: a genuinely region-less StoredCount row (Region == "", exactly the
// shape GCP's aggregatedList produces — compute.instances rows carry an empty
// region) used to share its
// per-region key with the cross-region accumulator's key, because both were
// folded into one map under the convention "empty region = the totals bucket".
// Writing the per-region entry then overwrote the accumulator, and the
// read-then-add that followed doubled that row's own contribution into the
// total. Two separate maps (perRegion, allRegions) make the collision
// structurally impossible rather than avoided by convention.
func TestIndexCounts_EmptyRegionDoesNotDoubleCount(t *testing.T) {
	// A single region-less row — the GCP compute.instances shape.
	idx := indexCounts([]StoredCount{
		{Region: "", Type: "gce_instance", Stored: 40000, Absent: 1200, Confirmed: 900},
	})

	sc, ok := ParseScope("global/compute.instances")
	require.True(t, ok)
	pop := idx.lookup(sc, "gce_instance")

	require.Equal(t, 40000, pop.Stored, "a single region-less row must not be counted twice")
	require.Equal(t, 1200, pop.Absent)
	require.Equal(t, 900, pop.Confirmed)
}

// TestIndexCounts_RegionScopedAndRegionLessDoNotCollide covers the mixed case: a
// region-scoped family's per-region rows must accumulate into allRegions exactly
// once each, independently of whatever region-less rows for OTHER types are also
// present in the same sweep.
func TestIndexCounts_RegionScopedAndRegionLessDoNotCollide(t *testing.T) {
	idx := indexCounts([]StoredCount{
		{Region: "eu-west-1", Type: "ec2_instance", Stored: 100, Absent: 5, Confirmed: 3},
		{Region: "us-east-1", Type: "ec2_instance", Stored: 200, Absent: 10, Confirmed: 6},
		{Region: "", Type: "gce_instance", Stored: 500, Absent: 20, Confirmed: 15},
	})

	ec2, ok := ParseScope("eu-west-1/ec2:instances")
	require.True(t, ok)
	require.Equal(t, Population{Stored: 100, Absent: 5, Confirmed: 3}, idx.lookup(ec2, "ec2_instance"),
		"a region-scoped lookup must read its own region only")

	gce, ok := ParseScope("global/compute.instances")
	require.True(t, ok)
	require.Equal(t, Population{Stored: 500, Absent: 20, Confirmed: 15}, idx.lookup(gce, "gce_instance"),
		"the region-less family's total must be exactly its one row, unaffected by the region-scoped rows")
}

// A type outside TombstoneEligibleTypes is never enforced, even when a caller
// builds the Service with it on the list directly.
func TestEnforceScoped_RefusesTypesNotTombstoneEligible(t *testing.T) {
	svc := NewService(ModeEnforce, map[string]bool{"ec2_instance": true, "gce_instance": true, "vpc": true}, nil, nil, nil, nil)
	require.False(t, svc.enforceScoped("ec2_instance"))
	require.False(t, svc.enforceScoped("gce_instance"))
	require.True(t, svc.enforceScoped("vpc"))
}

// A per-repository scope is audited for the sync worker's reconciliation and
// is not evaluated here: one stored record and four gauge series per
// repository and kind would be thousands per connector, each the same
// population_too_small refusal.
func TestEvaluate_PerRepositoryScopesAreNotRecordedPerScope(t *testing.T) {
	for _, family := range []string{"github:declared-k8s", "github:declared-tf", "github:declared-images", "github:declared-identities"} {
		sc, ok := ParseScope("org/app/" + family)
		require.True(t, ok, family)
		require.True(t, sc.Family.PerRepository && sc.Family.RegionScoped, family)
		require.Equal(t, "org/app", sc.Region, "the repository is the prefix, slash included")
		require.NotContains(t, EnforceableTypes(), sc.Family.Types[0], "the population read must not group a type by thousands of repositories")
	}

	metrics := &fakeMetrics{}
	svc := NewService(ModeEnforce, map[string]bool{"vpc": true}, &fakePopulationReader{}, &fakeStore{}, fakeEdgeHealth{}, metrics)
	n, err := svc.Evaluate(context.Background(), Sweep{
		ConnectorID: "conn-1", At: time.Now(),
		Scope: []ScopeEnumeration{
			{Scope: "org/app/github:declared-k8s", Types: []string{"declared_k8s_workload"}, Count: 3},
			{Scope: "123/github:repos", Types: []string{"github_repo"}, Count: 1},
		},
	})
	require.NoError(t, err)
	require.Zero(t, n)
	require.Len(t, metrics.verdicts, 1)
	require.Equal(t, "123/github:repos", metrics.verdicts[0].scope)
}

// last_seen is not refreshed by every sweep that sees an asset: a sync whose
// rows are unchanged leaves its write out for up to StampLag. An asset seen
// alive by such a sweep and missing from the next must not read as confirmed
// absent, so the confirm cutoff sits StampLag (and the skew) further back than
// ConfirmWindow — for the count and for the ids that become tombstones alike.
func TestEvaluate_ConfirmCutoffAllowsForStampLag(t *testing.T) {
	sweepAt := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	scope := "us-east-1/ec2:security-groups"
	pop := &fakePopulationReader{
		staleness:  []StoredCount{{Region: "us-east-1", Type: "security_group", Stored: 20, Absent: 5, Confirmed: 5}},
		candidates: map[string][]Candidate{"security_group": {{ID: "sg-1", LastSeen: sweepAt.Add(-12 * time.Hour)}}},
	}
	prev := sweepAt.Add(-3 * time.Hour)
	store := &fakeStore{states: map[ScopeKey]ScopeState{
		{Scope: scope, AssetType: "security_group"}: {LastCompleteAt: prev, PrevCompleteAt: prev},
	}}
	svc := NewService(ModeEnforce, map[string]bool{"security_group": true}, pop, store, fakeEdgeHealth{}, nil)

	_, err := svc.Evaluate(context.Background(), Sweep{ConnectorID: "conn-1", At: sweepAt,
		Scope: []ScopeEnumeration{{Scope: scope, Types: []string{"security_group"}, Count: 20}}})
	require.NoError(t, err)

	want := sweepAt.Add(-ConfirmWindow - StampLag - observationSkew)
	require.Equal(t, want, pop.confirmedBefore)
	require.Equal(t, want, pop.candidatesBefore, "the ids fetched for tombstones use the same cutoff as the count")
	require.Equal(t, sweepAt.Add(-observationSkew), pop.absentBefore, "absence from this sweep is unaffected")
	require.Equal(t, 1, store.tombstonesByType["security_group"])
}

// A family claimed type by type is one claim per type. Each type is decided
// once, on its own claim's count: never on a sibling type's count, and never
// once per sibling claim.
func TestEvaluate_TypeByTypeClaimsDecideEachTypeOnItsOwnCount(t *testing.T) {
	scope := "123/github:workflows"
	store := &fakeStore{}
	svc := NewService(ModeShadow, nil, &fakePopulationReader{}, store, fakeEdgeHealth{}, nil)
	_, err := svc.Evaluate(context.Background(), Sweep{ConnectorID: "conn-1", At: time.Now(), Scope: []ScopeEnumeration{
		{Scope: scope, Types: []string{"github_workflow"}, Count: 7},
		{Scope: scope, Types: []string{"github_workflow_reference"}, Count: 2},
		{Scope: scope, Types: []string{"declared_ci_access"}, Count: 1},
	}})
	require.NoError(t, err)
	got := map[string]int{}
	for _, r := range store.records {
		_, dup := got[r.AssetType]
		require.False(t, dup, "%s decided twice", r.AssetType)
		got[r.AssetType] = r.Enumerated
	}
	require.Equal(t, map[string]int{"github_workflow": 7, "github_workflow_reference": 2, "declared_ci_access": 1}, got)
}

// The accounts of an organization connector share a region's scope key, but
// the population is read per region and type: a decision over it cannot tell
// one account's absent rows from another's. Each (scope, type) is decided
// once, and refused when several accounts claimed it; two claims by one
// account keep the smaller count.
func TestEvaluate_ScopeClaimedByTwoAccountsIsDecidedOnceAndRefused(t *testing.T) {
	scope := "eu-west-1/ec2:instances"
	store := &fakeStore{}
	svc := NewService(ModeShadow, nil, &fakePopulationReader{}, store, fakeEdgeHealth{}, nil)
	_, err := svc.Evaluate(context.Background(), Sweep{ConnectorID: "conn-1", At: time.Now(), Scope: []ScopeEnumeration{
		{Scope: scope, Types: []string{"ec2_instance"}, Count: 5, Account: "111111111111"},
		{Scope: scope, Types: []string{"ec2_instance"}, Count: 7, Account: "222222222222"},
		{Scope: "us-east-1/ec2:instances", Types: []string{"ec2_instance"}, Count: 9, Account: "111111111111"},
		{Scope: "us-east-1/ec2:instances", Types: []string{"ec2_instance"}, Count: 4, Account: "111111111111"},
	}})
	require.NoError(t, err)
	require.Len(t, store.records, 2, "one decision per (scope, type)")
	require.Equal(t, scope, store.records[0].Scope)
	require.Equal(t, RefusalAccountsShareScope, store.records[0].Refusal)
	require.Equal(t, 12, store.records[0].Enumerated)
	require.NotEqual(t, RefusalAccountsShareScope, store.records[1].Refusal, "one account's claims are its own decision")
	require.Equal(t, 4, store.records[1].Enumerated, "the smaller of one account's two counts")
}

// One account of an organization connector claims a scope whose stored rows
// are several accounts' (another account's listing failed this sweep): the
// population cannot tell that account's rows from the claimant's, so the
// claim is refused like a scope several accounts claimed. A claim with no
// account, and an account's claim on its own rows alone, are still decided.
func TestEvaluate_OneAccountsClaimOnSeveralAccountsRowsIsRefused(t *testing.T) {
	scope := "eu-west-1/ec2:instances"
	refusal := func(accounts []string, claimAccount string) string {
		store := &fakeStore{}
		pop := &fakePopulationReader{staleness: []StoredCount{{Region: "eu-west-1", Type: "ec2_instance", Stored: 40, Absent: 20, Confirmed: 20, Accounts: accounts}}}
		svc := NewService(ModeShadow, nil, pop, store, fakeEdgeHealth{}, nil)
		_, err := svc.Evaluate(context.Background(), Sweep{ConnectorID: "conn-1", At: time.Now(), Scope: []ScopeEnumeration{
			{Scope: scope, Types: []string{"ec2_instance"}, Count: 20, Account: claimAccount},
		}})
		require.NoError(t, err)
		require.Len(t, store.records, 1)
		return store.records[0].Refusal
	}
	require.Equal(t, RefusalAccountsShareScope, refusal([]string{"111111111111", "222222222222"}, "111111111111"))
	require.NotEqual(t, RefusalAccountsShareScope, refusal([]string{"111111111111"}, "111111111111"))
	require.NotEqual(t, RefusalAccountsShareScope, refusal([]string{"111111111111", "222222222222"}, ""))
	require.NotEqual(t, RefusalAccountsShareScope, refusal(nil, "111111111111"))
}

// The distinct accounts of a non-region-scoped population are the union of
// each region's: one account per region, in two regions, is two accounts.
func TestIndexCounts_AccountsUnionAcrossRegions(t *testing.T) {
	idx := indexCounts([]StoredCount{
		{Region: "eu-west-1", Type: "s3_bucket", Stored: 1, Accounts: []string{"111111111111"}},
		{Region: "us-east-1", Type: "s3_bucket", Stored: 1, Accounts: []string{"222222222222", ""}},
		{Region: "us-west-2", Type: "s3_bucket", Stored: 1, Accounts: []string{"111111111111"}},
	})
	sc, ok := ParseScope("global/s3:buckets")
	require.True(t, ok)
	require.Equal(t, 2, idx.lookup(sc, "s3_bucket").Accounts)
	regional, ok := ParseScope("eu-west-1/ec2:instances")
	require.True(t, ok)
	require.Zero(t, idx.lookup(regional, "ec2_instance").Accounts)
}
