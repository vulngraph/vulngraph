package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// fakeInventory groups its assets the way inventorySamples does
// (sampleByEvidence) and returns the first member of each group in input
// order, as ClickHouse's GROUP BY returns whichever row it read first.
type fakeInventory struct {
	samples []asset.Asset
	err     error
	spec    EvidenceSpec
	// providers, when set, is what Providers returns; otherwise it is the
	// providers of samples, as the live inventory would hold them.
	providers []string
}

func (f *fakeInventory) Samples(_ context.Context, spec EvidenceSpec) ([]Sample, error) {
	f.spec = spec
	if f.err != nil {
		return nil, f.err
	}
	return samplesOf(spec, f.samples), nil
}

// samplesOf is inventorySamples over assets: rows a swept connector's latest
// successful sync did not see are left out, or kept as unread in a region it
// leaves out (sweepState); rows in a region an admin excluded from their
// connector are unread too (excludedRow). Then each (provider, type, reduced
// evidence, unread region) is one sample (sampleByEvidence) counting its
// members and naming up to maxSampleIDs of them in input order.
func samplesOf(spec EvidenceSpec, assets []asset.Asset) []Sample {
	var read []asset.Asset
	unread := map[string][]asset.Asset{}
	for _, a := range assets {
		switch dropped, isUnread := sweepState(spec.Sweeps, a); {
		case dropped:
		case isUnread || excludedRow(spec.Excluded, a):
			unread[a.Region] = append(unread[a.Region], a)
		default:
			read = append(read, a)
		}
	}
	out := groupSamples(spec, read, false, "")
	for _, region := range slices.Sorted(maps.Keys(unread)) {
		out = append(out, groupSamples(spec, unread[region], true, region)...)
	}
	return out
}

// excludedRow is the SQL's excluded-region condition for one asset.
func excludedRow(excl []ConnectorRegions, a asset.Asset) bool {
	for _, e := range excl {
		if e.ConnectorID == a.Metadata["prov_connector_id"] && slices.Contains(e.Regions, a.Region) {
			return true
		}
	}
	return false
}

func groupSamples(spec EvidenceSpec, kept []asset.Asset, unread bool, region string) []Sample {
	reps := sampleByEvidence(spec, kept)
	out := make([]Sample, len(reps))
	at := map[string]int{}
	for i, r := range reps {
		out[i].Asset, out[i].Unread = r, unread
		out[i].Region = region
		at[evidenceGroupKey(r)] = i
	}
	for _, a := range kept {
		i := at[evidenceGroupKey(reduceEvidence(spec, a))]
		out[i].Members++
		if len(out[i].MemberIDs) < maxSampleIDs {
			out[i].MemberIDs = append(out[i].MemberIDs, a.ID)
		}
	}
	return out
}

// sweepState is the SQL's sweep condition for one asset: a swept connector's
// row its latest sync did not see is dropped, unless it sits in a region that
// sync leaves out and its region's scope read it, which keeps it as unread.
func sweepState(sweeps []ConnectorSweep, a asset.Asset) (dropped, unread bool) {
	for _, sw := range sweeps {
		if sw.ConnectorID != a.Metadata["prov_connector_id"] {
			continue
		}
		switch {
		case a.LastSeen.Unix() >= sw.Before.Unix():
			return false, false
		case slices.Contains(sw.Unread, a.Region) && a.Metadata[asset.MetaReadScope] == asset.ReadScopeRegion:
			return false, true
		}
		return true, false
	}
	return false, false
}

func (f *fakeInventory) Providers(context.Context) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.providers != nil {
		return f.providers, nil
	}
	var out []string
	for _, a := range f.samples {
		if !slices.Contains(out, string(a.Provider)) {
			out = append(out, string(a.Provider))
		}
	}
	return out, nil
}

// fullInventory holds, per (provider, type) any mapped check reads, one asset
// carrying every key those checks read, plus a CIEM-graded principal for each
// CIEM scope — an estate where everything was assessed.
func fullInventory() *fakeInventory {
	reg := checks.Default()
	type key struct {
		p asset.Provider
		t string
	}
	merged := map[key]map[string]string{}
	var order []key
	for _, c := range controls {
		for _, id := range c.CheckIDs {
			chk, ok := reg.ByID(id)
			if !ok {
				continue
			}
			k := key{chk.Provider, chk.AssetType}
			md, seen := merged[k]
			if !seen {
				md = map[string]string{}
				merged[k] = md
				order = append(order, k)
			}
			for _, rk := range chk.RequiredKeys {
				md[rk] = "observed"
				if rk == "ingress" || rk == "egress" {
					md[rk] = "[]" // rule lists must decode to count as observed
				}
			}
		}
	}
	// A type-less check applies to every asset of its provider, so every
	// sample of that provider carries its keys too.
	for k, md := range merged {
		if k.t != "" {
			continue
		}
		for o, omd := range merged {
			if o.p == k.p {
				for rk, v := range md {
					omd[rk] = v
				}
			}
		}
	}
	inv := &fakeInventory{}
	for _, k := range order {
		inv.samples = append(inv.samples, asset.Asset{Provider: k.p, Type: k.t, Metadata: merged[k]})
	}
	inv.samples = append(inv.samples,
		asset.Asset{Provider: asset.ProviderAWS, Type: "iam_role", Metadata: map[string]string{ciem.MetaPrivilegeTier: ciem.TierStandard, "policies": "[]", ciem.MetaAWSOrganizationComplete: "true"}},
		asset.Asset{Provider: asset.ProviderGCP, Type: "gcp_service_account", Metadata: map[string]string{ciem.MetaPrivilegeTier: ciem.TierStandard, "permissions": "", "permissions_complete": "true"}},
	)
	return inv
}

func newTestService(f CheckIDs) *Service {
	inv := fullInventory()
	return NewService(f, inv, checks.Default(), freshFor(inv.samples))
}

// fakeFindings serves findings as the finding service's compliance reads
// would. excludedScope holds the resources in an admin-excluded region, whose
// findings those reads leave out (finding.ExcludedScope).
type fakeFindings struct {
	findings      []finding.Finding
	err           error
	excludedScope map[string]bool
}

func (f fakeFindings) OpenCheckIDs(_ context.Context, _ string) (finding.OpenChecks, error) {
	if f.err != nil {
		return finding.OpenChecks{}, f.err
	}
	return splitOpen(f.findings, f.excludedScope), nil
}

func (f fakeFindings) OpenResourceSets(_ context.Context, ids []string) (map[string]finding.CheckResources, error) {
	return openResources(f.findings, f.excludedScope, ids), nil
}

func (f fakeFindings) OpenResourceCounts(_ context.Context, pairs []finding.ControlCheck) (map[string]finding.ResourceCount, map[string]finding.ResourceCount, error) {
	byControl, byCheck := openCounts(f.findings, f.excludedScope, pairs)
	return byControl, byCheck, nil
}

func (f fakeFindings) OpenGradeCounts(_ context.Context, pairs []finding.ControlCheck, excluded []finding.ControlCheckResource) (map[finding.ControlCheck]finding.GradeCounts, error) {
	return openGrades(f.findings, f.excludedScope, pairs, excluded), nil
}

// openGrades is finding.CHRepo.OpenGradeCounts over fs: per pair, the open
// live findings no excluded triple names, by severity and score band.
func openGrades(fs []finding.Finding, dead map[string]bool, pairs []finding.ControlCheck, excluded []finding.ControlCheckResource) map[finding.ControlCheck]finding.GradeCounts {
	out := map[finding.ControlCheck]finding.GradeCounts{}
	for _, p := range pairs {
		for _, fnd := range fs {
			if fnd.CheckID != p.Check || dead[fnd.ResourceID] || fnd.Source == finding.SourceIaC ||
				slices.Contains(excluded, finding.ControlCheckResource{Control: p.Control, Check: p.Check, Resource: fnd.ResourceID}) {
				continue
			}
			g, ok := out[p]
			if !ok {
				g = finding.GradeCounts{BySeverity: map[finding.Severity]int{}, ByScoreBand: map[string]int{}}
			}
			g.BySeverity[fnd.Severity]++
			g.ByScoreBand[fnd.ScoreBand]++
			out[p] = g
		}
	}
	return out
}

// openCounts is finding.CHRepo.OpenResourceCounts over fs.
func openCounts(fs []finding.Finding, dead map[string]bool, pairs []finding.ControlCheck) (map[string]finding.ResourceCount, map[string]finding.ResourceCount) {
	var checks []string
	for _, p := range pairs {
		checks = append(checks, p.Check)
	}
	sets := openResources(fs, dead, checks)
	byCheck := map[string]finding.ResourceCount{}
	for id, cr := range sets {
		byCheck[id] = finding.ResourceCount{Resources: len(cr.Resources), Unnamed: cr.Unnamed}
	}
	union, unnamed := map[string]map[string]bool{}, map[string]bool{}
	for _, p := range pairs {
		cr, ok := sets[p.Check]
		if !ok {
			continue
		}
		if union[p.Control] == nil {
			union[p.Control] = map[string]bool{}
		}
		for _, r := range cr.Resources {
			union[p.Control][r] = true
		}
		unnamed[p.Control] = unnamed[p.Control] || cr.Unnamed
	}
	byControl := map[string]finding.ResourceCount{}
	for ctl, rs := range union {
		byControl[ctl] = finding.ResourceCount{Resources: len(rs), Unnamed: unnamed[ctl]}
	}
	return byControl, byCheck
}

// openResources is finding.CHRepo.OpenResourceSets over fs: per requested
// check with an open live finding, the distinct resources those findings name
// and whether one names none.
func openResources(fs []finding.Finding, dead map[string]bool, ids []string) map[string]finding.CheckResources {
	out := map[string]finding.CheckResources{}
	for _, fnd := range fs {
		if fnd.CheckID == "" || dead[fnd.ResourceID] || fnd.Source == finding.SourceIaC || !slices.Contains(ids, fnd.CheckID) {
			continue
		}
		cr := out[fnd.CheckID]
		switch {
		case fnd.ResourceID == "":
			cr.Unnamed = true
		case !slices.Contains(cr.Resources, fnd.ResourceID):
			cr.Resources = append(cr.Resources, fnd.ResourceID)
		}
		out[fnd.CheckID] = cr
	}
	return out
}

// splitOpen is finding.CHRepo.OpenCheckIDs over fs: a finding on a verified
// corpse (dead) is gone, a SourceIaC finding is declared, any other is live.
func splitOpen(fs []finding.Finding, dead map[string]bool) finding.OpenChecks {
	live, declared := map[string]bool{}, map[string]bool{}
	for _, fnd := range fs {
		switch {
		case fnd.CheckID == "", fnd.ResourceID != "" && dead[fnd.ResourceID]:
		case fnd.Source == finding.SourceIaC:
			declared[fnd.CheckID] = true
		default:
			live[fnd.CheckID] = true
		}
	}
	return finding.OpenChecks{Live: slices.Sorted(maps.Keys(live)), Declared: slices.Sorted(maps.Keys(declared))}
}

func TestCompute_AllPassingWhenNoFindings(t *testing.T) {
	cov, err := newTestService(fakeFindings{}).Compute(context.Background())
	require.NoError(t, err)
	require.Equal(t, cov.Total, cov.Passing)
	require.Equal(t, len(controls), cov.Total)
}

func TestCompute_ControlFailsWhenCheckHasFinding(t *testing.T) {
	svc := newTestService(fakeFindings{findings: []finding.Finding{
		{CheckID: "aws-ec2-public-ip"},
	}})
	cov, err := svc.Compute(context.Background())
	require.NoError(t, err)
	require.Equal(t, cov.Total-1, cov.Passing)

	for _, s := range cov.Controls {
		if s.Control.ID == "CIS-AWS-4.1" {
			require.False(t, s.Passing, "control with a failing check must not pass")
		} else {
			require.True(t, s.Passing)
		}
	}
}

func TestCompute_PropagatesError(t *testing.T) {
	_, err := newTestService(fakeFindings{err: errors.New("ch down")}).Compute(context.Background())
	require.ErrorContains(t, err, "ch down")
}

// livenessAwareFindings models the contract finding.CHRepo's distinctCheckIDs
// now implements in SQL: a finding is excluded from the failing set ONLY when
// its resource_id is a resource this fake has explicitly marked verified-dead.
// A finding whose resource_id is unmarked (live, or of unknown liveness — this
// fake makes no distinction between the two, exactly as distinctCheckIDs does
// not: neither is ever excluded) still counts. This is the compliance-level
// twin of TestCHRepo_DistinctCheckIDsAppliesEphemeralLiveness (finding package,
// integration-tagged, against real ClickHouse) — that test proves the SQL
// implements this contract; these prove Compute behaves correctly given it.
type livenessAwareFindings struct {
	findings []finding.Finding
	dead     map[string]bool // resource_id -> verified corpse
}

func (f livenessAwareFindings) OpenCheckIDs(context.Context, string) (finding.OpenChecks, error) {
	// State 2 (evidence provably gone) is never counted; states 1 and 3 (live
	// or unknown) always are.
	return splitOpen(f.findings, f.dead), nil
}

func (f livenessAwareFindings) OpenResourceCounts(_ context.Context, pairs []finding.ControlCheck) (map[string]finding.ResourceCount, map[string]finding.ResourceCount, error) {
	byControl, byCheck := openCounts(f.findings, f.dead, pairs)
	return byControl, byCheck, nil
}

func (f livenessAwareFindings) OpenGradeCounts(_ context.Context, pairs []finding.ControlCheck, excluded []finding.ControlCheckResource) (map[finding.ControlCheck]finding.GradeCounts, error) {
	return openGrades(f.findings, f.dead, pairs, excluded), nil
}

func (f livenessAwareFindings) OpenResourceSets(_ context.Context, ids []string) (map[string]finding.CheckResources, error) {
	return openResources(f.findings, f.dead, ids), nil
}

// TestCompute_EvidenceStates covers the three evidence states that must be
// distinguished, plus a control whose evidence is split across a live and a
// dead asset.
func TestCompute_EvidenceStates(t *testing.T) {
	tests := []struct {
		name        string
		findings    []finding.Finding
		dead        map[string]bool
		wantFailing bool // does CIS-AWS-4.1 (aws-ec2-public-ip) fail?
	}{
		{
			name: "live evidence fails the control",
			findings: []finding.Finding{
				{CheckID: "aws-ec2-public-ip", ResourceID: "live-1"},
			},
			dead:        map[string]bool{},
			wantFailing: true,
		},
		{
			name: "evidence on a verified-dead asset does not fail the control",
			findings: []finding.Finding{
				{CheckID: "aws-ec2-public-ip", ResourceID: "dead-1"},
			},
			dead:        map[string]bool{"dead-1": true},
			wantFailing: false,
		},
		{
			name: "unknown liveness (no resource_id / unresolvable asset) still fails the control",
			findings: []finding.Finding{
				{CheckID: "aws-ec2-public-ip", ResourceID: ""},
			},
			dead:        map[string]bool{},
			wantFailing: true,
		},
		{
			name: "evidence split across one live and one dead asset still fails the control",
			findings: []finding.Finding{
				{CheckID: "aws-ec2-public-ip", ResourceID: "live-1"},
				{CheckID: "aws-ec2-public-ip", ResourceID: "dead-1"},
			},
			dead:        map[string]bool{"dead-1": true},
			wantFailing: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cov, err := newTestService(livenessAwareFindings{findings: tc.findings, dead: tc.dead}).
				Compute(context.Background())
			require.NoError(t, err)

			var found bool
			for _, s := range cov.Controls {
				if s.Control.ID != "CIS-AWS-4.1" {
					continue
				}
				found = true
				require.Equal(t, !tc.wantFailing, s.Passing)
			}
			require.True(t, found, "CIS-AWS-4.1 must be present in every Compute result")
		})
	}
}

func TestHandler_Get(t *testing.T) {
	h := NewHandler(newTestService(fakeFindings{findings: []finding.Finding{{CheckID: "github-public-repo"}}}))

	rec := httptest.NewRecorder()
	h.Get(rec, httptest.NewRequest(http.MethodGet, "/api/compliance", nil))

	require.Equal(t, http.StatusOK, rec.Code)
	var cov Coverage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &cov))
	require.Equal(t, len(controls), cov.Total)
	require.Equal(t, len(controls)-1, cov.Passing)
}

func TestHandler_Get_Error500(t *testing.T) {
	h := NewHandler(newTestService(fakeFindings{err: errors.New("boom")}))
	rec := httptest.NewRecorder()
	h.Get(rec, httptest.NewRequest(http.MethodGet, "/api/compliance", nil))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}

// TestCompute_NeverAssessedIsNotPassing pins the "no findings == compliant"
// hole: with no connector (empty inventory) every control used to report
// Passing. A control passes only when one of its checks could evaluate a live
// asset; an open finding still fails it regardless.
func TestCompute_NeverAssessedIsNotPassing(t *testing.T) {
	svc := NewService(fakeFindings{findings: []finding.Finding{{CheckID: "github-public-repo"}}}, &fakeInventory{}, checks.Default(), &fakeConnectors{})
	cov, err := svc.Compute(context.Background())
	require.NoError(t, err)
	require.Zero(t, cov.Passing, "nothing was assessed, so nothing passes")
	require.Equal(t, 1, cov.Failing, "an open finding fails its control even without inventory")
	require.Equal(t, cov.Total-1, cov.OutOfScope, "no connector and no inventory: every other control is out of scope")
	for _, st := range cov.Controls {
		if st.Control.ID == "CIS-GH-1.1" {
			require.Equal(t, StateFailing, st.State)
			continue
		}
		require.Equal(t, StateOutOfScope, st.State, st.Control.ID)
		require.False(t, st.Passing)
	}
	for _, fw := range cov.Frameworks {
		require.Equal(t, fw.Total, fw.Passing+fw.Failing+fw.Partial+fw.NotAssessed+fw.OutOfScope, fw.Framework)
	}
}

func TestCompute_AssessmentNeedsAnEvaluableApplicableAsset(t *testing.T) {
	state := func(inv *fakeInventory, controlID string) string {
		t.Helper()
		cov, err := NewService(fakeFindings{}, inv, checks.Default(), freshFor(inv.samples)).Compute(context.Background())
		require.NoError(t, err)
		for _, st := range cov.Controls {
			if st.Control.ID == controlID {
				return st.State
			}
		}
		t.Fatalf("control %s missing", controlID)
		return ""
	}

	// aws-s3-public-bucket reads "public" and "bpa_all_enabled": a bucket
	// collected without them could not be evaluated (some value of either
	// would have fired the check).
	blind := &fakeInventory{samples: []asset.Asset{{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{}}}}
	require.Equal(t, StateNotAssessed, state(blind, "CIS-AWS-2.1"), "the check could not evaluate the only bucket")

	// The bucket carries what aws-s3-public-bucket reads, but not the ACL keys
	// aws-s3-public-read/-write read: those two checks evaluated nothing.
	seen := &fakeInventory{samples: []asset.Asset{{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{"public": "false", "bpa_all_enabled": "true"}}}}
	require.Equal(t, StatePartial, state(seen, "CIS-AWS-2.1"), "two of three mapped checks evaluated nothing")
	require.NotContains(t, seen.spec.Types, "", "the inventory read is scoped to concrete types")
	require.Contains(t, seen.spec.Types, "s3_bucket")

	full := &fakeInventory{samples: []asset.Asset{{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{
		"public": "false", "bpa_all_enabled": "true", "public_read": "false", "public_write": "false",
	}}}}
	require.Equal(t, StatePassing, state(full, "CIS-AWS-2.1"))

	wrongProvider := &fakeInventory{samples: []asset.Asset{{Provider: asset.ProviderGCP, Type: "s3_bucket", Metadata: map[string]string{"public": "false"}}}}
	require.Equal(t, StateOutOfScope, state(wrongProvider, "CIS-AWS-2.1"), "no AWS connector or inventory: nothing to assess")

	// CIEM rules are not registry checks: a principal of their scope that CIEM
	// actually graded assesses them. One it never graded, or whose permission
	// set it could not read, says nothing about escalation paths.
	principal := func(tier string) asset.Asset {
		md := map[string]string{"policies": "[]", ciem.MetaAWSOrganizationComplete: "true", ciem.MetaGroupPoliciesComplete: "true"}
		if tier != "" {
			md[ciem.MetaPrivilegeTier] = tier
		}
		return asset.Asset{Provider: asset.ProviderAWS, Type: "iam_user", Metadata: md}
	}
	principals := func(as ...asset.Asset) *fakeInventory { return &fakeInventory{samples: as} }
	require.Equal(t, StateOutOfScope, state(&fakeInventory{}, "SOC2-CC6.3-AWS"))
	require.Equal(t, StateNotAssessed, state(principals(principal("")), "SOC2-CC6.3-AWS"), "never graded by CIEM")
	require.Equal(t, StateNotAssessed, state(principals(principal(ciem.TierUnknown)), "SOC2-CC6.3-AWS"), "permissions unread")
	require.Equal(t, StatePassing, state(principals(principal(ciem.TierStandard)), "SOC2-CC6.3-AWS"))
}

// TestCompute_OneUnevaluableAssetBlocksAssessment: a check is assessed only
// when it evaluated EVERY asset it applies to — an evaluable asset must not
// vouch for one next to it that was never observed (the requirements
// rollup's classify rule).
func TestCompute_OneUnevaluableAssetBlocksAssessment(t *testing.T) {
	fullBucket := asset.Asset{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{
		"public": "false", "bpa_all_enabled": "true", "public_read": "false", "public_write": "false",
	}}
	blindBucket := asset.Asset{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{}}
	graded := asset.Asset{Provider: asset.ProviderAWS, Type: "iam_user", Metadata: map[string]string{
		ciem.MetaPrivilegeTier: ciem.TierStandard, ciem.MetaPrivilegeTierSource: ciem.TierSourceCIEM, "policies": "[]", ciem.MetaAWSOrganizationComplete: "true", ciem.MetaGroupPoliciesComplete: "true",
	}}
	ungraded := asset.Asset{Provider: asset.ProviderAWS, Type: "iam_user", Metadata: map[string]string{
		ciem.MetaPrivilegeTier: ciem.TierUnknown, ciem.MetaPrivilegeTierSource: ciem.TierSourceNoPermData,
	}}
	collectorAdmin := asset.Asset{Provider: asset.ProviderAWS, Type: "iam_user", Metadata: map[string]string{
		ciem.MetaPrivilegeTier: ciem.TierAdmin, ciem.MetaPrivilegeTierSource: ciem.TierSourceCollector, "admin": "true",
	}}
	tests := []struct {
		name    string
		samples []asset.Asset
		control string
		want    string
	}{
		{"evaluable bucket beside a blind one", []asset.Asset{fullBucket, blindBucket}, "CIS-AWS-2.1", StateNotAssessed},
		{"only evaluable buckets", []asset.Asset{fullBucket}, "CIS-AWS-2.1", StatePassing},
		{"graded principal beside an unknown one", []asset.Asset{graded, ungraded}, "SOC2-CC6.3-AWS", StateNotAssessed},
		{"collector-only admin, permissions unread", []asset.Asset{collectorAdmin}, "SOC2-CC6.3-AWS", StateNotAssessed},
		{"graded principals only", []asset.Asset{graded}, "SOC2-CC6.3-AWS", StatePassing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cov, err := NewService(fakeFindings{}, &fakeInventory{samples: tt.samples}, checks.Default(), freshFor(tt.samples)).Compute(context.Background())
			require.NoError(t, err)
			for _, st := range cov.Controls {
				if st.Control.ID == tt.control {
					require.Equal(t, tt.want, st.State)
					return
				}
			}
			t.Fatalf("control %s missing", tt.control)
		})
	}
}

// TestCompute_CloudWithoutInventoryIsOutOfScope: SEC-DNS-1.1 maps an AWS and
// a GCP check; an AWS-only estate that evaluated the AWS one passes it rather
// than leaving it permanently partial. An AWS estate with no hosted zones at
// all is still not assessed: missing inventory in a covered cloud is unknown.
func TestCompute_CloudWithoutInventoryIsOutOfScope(t *testing.T) {
	reg := checks.Default()
	awsChk, ok := reg.ByID("dns-cname-takeover-risk")
	require.True(t, ok)
	gcpChk, ok := reg.ByID("gcp-dns-cname-takeover-risk")
	require.True(t, ok)
	evaluable := func(chk checks.Check) asset.Asset {
		md := map[string]string{}
		for _, k := range chk.RequiredKeys {
			md[k] = "observed"
		}
		return asset.Asset{Provider: chk.Provider, Type: chk.AssetType, Metadata: md}
	}
	state := func(samples ...asset.Asset) string {
		t.Helper()
		cov, err := NewService(fakeFindings{}, &fakeInventory{samples: samples}, reg, freshFor(samples)).Compute(context.Background())
		require.NoError(t, err)
		for _, st := range cov.Controls {
			if st.Control.ID == "SEC-DNS-1.1" {
				return st.State
			}
		}
		t.Fatal("SEC-DNS-1.1 missing")
		return ""
	}
	require.Equal(t, StatePassing, state(evaluable(awsChk)), "no GCP connector or inventory: the GCP check is out of scope")
	require.Equal(t, StatePassing, state(evaluable(awsChk), evaluable(gcpChk)))
	require.Equal(t, StatePartial, state(evaluable(awsChk), asset.Asset{Provider: asset.ProviderGCP, Type: "gcp_service_account"}),
		"GCP has inventory but nothing the GCP check evaluated")
	require.Equal(t, StateNotAssessed, state(asset.Asset{Provider: asset.ProviderAWS, Type: "iam_user"}),
		"AWS inventory without hosted zones is not evidence")
	require.Equal(t, StateOutOfScope, state(), "no connector and no inventory at all: nothing could be looked at")
}

// TestCompute_DNSTakeoverNeedsJudgedRecords: SEC-DNS-1.1 passes only on DNS
// records the takeover check could judge. Hosted zones with no record read,
// and a record whose target is unknown (an IP no account read ever held, a
// zone read in part), are not evidence of a clean estate.
func TestCompute_DNSTakeoverNeedsJudgedRecords(t *testing.T) {
	reg := checks.Default()
	record := func(verdict string) asset.Asset {
		return asset.Asset{Provider: asset.ProviderAWS, Type: "dns_record", Metadata: map[string]string{
			"type": "A", "values": "203.0.113.10", "takeover_target": verdict,
		}}
	}
	zone := asset.Asset{Provider: asset.ProviderAWS, Type: "dns_zone", Metadata: map[string]string{"records_read": "partial"}}
	state := func(samples ...asset.Asset) string {
		t.Helper()
		cov, err := NewService(fakeFindings{}, &fakeInventory{samples: samples}, reg, freshFor(samples)).Compute(context.Background())
		require.NoError(t, err)
		for _, st := range cov.Controls {
			if st.Control.ID == "SEC-DNS-1.1" {
				return st.State
			}
		}
		t.Fatal("SEC-DNS-1.1 missing")
		return ""
	}
	require.Equal(t, StateNotAssessed, state(zone), "zones with no DNS records collected are not evaluated")
	require.Equal(t, StateNotAssessed, state(zone, record("unknown")), "an unjudged record is not clean")
	require.Equal(t, StatePassing, state(zone, record("live")), "a record whose target exists passes")
	require.Equal(t, StateNotAssessed, state(record("live"), record("unknown")), "one unjudged record keeps the check unassessed")
}

func TestControlState(t *testing.T) {
	c := Control{ID: "X", CheckIDs: []string{"a", "b", "c"}}
	tests := []struct {
		name       string
		failing    []string
		assessed   []string
		outOfScope []string
		stale      []string
		want       string
	}{
		{"every check assessed on a stale cloud", nil, []string{"a", "b", "c"}, nil, []string{"a", "b", "c"}, StateNotAssessed},
		{"one check's cloud is stale", nil, []string{"a", "b", "c"}, nil, []string{"c"}, StatePartial},
		{"stale cloud out of scope leaves the denominator", nil, []string{"a", "b"}, []string{"c"}, []string{"c"}, StatePassing},
		{"open finding on a stale cloud still fails", []string{"a"}, []string{"a", "b", "c"}, nil, []string{"a", "b", "c"}, StateFailing},
		{"every check assessed, none failing", nil, []string{"a", "b", "c"}, nil, nil, StatePassing},
		{"some checks assessed", nil, []string{"a"}, nil, nil, StatePartial},
		{"all but one assessed", nil, []string{"a", "b"}, nil, nil, StatePartial},
		{"nothing assessed", nil, nil, nil, nil, StateNotAssessed},
		{"open finding with everything assessed", []string{"b"}, []string{"a", "b", "c"}, nil, nil, StateFailing},
		{"open finding with nothing assessed", []string{"c"}, nil, nil, nil, StateFailing},
		{"open finding with partial assessment", []string{"a"}, []string{"b"}, nil, nil, StateFailing},
		{"assessed checks outside the control do not count", nil, []string{"a", "b", "z"}, nil, nil, StatePartial},
		{"out-of-scope check leaves the denominator", nil, []string{"a", "b"}, []string{"c"}, nil, StatePassing},
		{"out-of-scope check with the rest partial", nil, []string{"a"}, []string{"c"}, nil, StatePartial},
		{"every check out of scope", nil, nil, []string{"a", "b", "c"}, nil, StateOutOfScope},
		{"every check out of scope, one stale", nil, nil, []string{"a", "b", "c"}, []string{"a"}, StateOutOfScope},
		{"all but one check out of scope, the last unassessed", nil, nil, []string{"a", "b"}, nil, StateNotAssessed},
		{"all but one check out of scope, the last on a stale cloud", nil, []string{"c"}, []string{"a", "b"}, []string{"c"}, StateNotAssessed},
		{"open finding on an out-of-scope check still fails", []string{"c"}, []string{"a", "b"}, []string{"c"}, nil, StateFailing},
	}
	set := func(ids []string) map[string]bool {
		m := map[string]bool{}
		for _, id := range ids {
			m[id] = true
		}
		return m
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := assessment{evaluated: set(tt.assessed), outOfScope: set(tt.outOfScope), stale: set(tt.stale)}
			require.Equal(t, tt.want, controlState(c, set(tt.failing), ev))
		})
	}
}

// TestCompute_StaleCloudEvidenceIsNotPassing: the default coverage applies the
// requirement rollup's cloud-evidence gate. A control whose only cloud cannot
// vouch for its inventory is not assessed however complete that inventory
// looks; an open finding still fails it; and the response names the clouds.
func TestCompute_StaleCloudEvidenceIsNotPassing(t *testing.T) {
	bucket := asset.Asset{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{
		"public": "false", "bpa_all_enabled": "true", "public_read": "false", "public_write": "false",
	}}
	reg := checks.Default()
	gcpDNS, ok := reg.ByID("gcp-dns-cname-takeover-risk")
	require.True(t, ok)
	awsDNS, ok := reg.ByID("dns-cname-takeover-risk")
	require.True(t, ok)
	evaluable := func(chk checks.Check) asset.Asset {
		md := map[string]string{}
		for _, k := range chk.RequiredKeys {
			md[k] = "observed"
		}
		return asset.Asset{Provider: chk.Provider, Type: chk.AssetType, Metadata: md}
	}
	old := syncedAt.Add(-3 * connector.DefaultStaleAfter)
	partial := conn(connector.TypeAWS, &syncedAt)
	partial.PartialStreak = connector.DefaultPartialStreakThreshold
	awsConns := func(cs ...connector.Connector) []connector.Connector { return cs }

	tests := []struct {
		name        string
		conns       []connector.Connector
		samples     []asset.Asset
		findings    []finding.Finding
		control     string
		want        string
		staleClouds []string
	}{
		{"fresh AWS evidence passes", awsConns(conn(connector.TypeAWS, &syncedAt)), []asset.Asset{bucket}, nil, "CIS-AWS-2.1", StatePassing, nil},
		{"AWS sync older than the stale window", awsConns(conn(connector.TypeAWS, &old)), []asset.Asset{bucket}, nil, "CIS-AWS-2.1", StateNotAssessed, []string{"aws"}},
		{"AWS connector keeps finishing partial", awsConns(partial), []asset.Asset{bucket}, nil, "CIS-AWS-2.1", StateNotAssessed, []string{"aws"}},
		{"one AWS account never synced", awsConns(conn(connector.TypeAWS, &syncedAt), conn(connector.TypeAWS, nil)), []asset.Asset{bucket}, nil, "CIS-AWS-2.1", StateNotAssessed, []string{"aws"}},
		{"AWS inventory no connector refreshes", nil, []asset.Asset{bucket}, nil, "CIS-AWS-2.1", StateNotAssessed, []string{"aws"}},
		{"open finding on a stale cloud still fails", awsConns(conn(connector.TypeAWS, &old)), []asset.Asset{bucket},
			[]finding.Finding{{CheckID: "aws-s3-public-bucket"}}, "CIS-AWS-2.1", StateFailing, []string{"aws"}},
		{"fresh AWS beside stale GCP is partial", awsConns(conn(connector.TypeAWS, &syncedAt), conn(connector.TypeGCP, &old)),
			[]asset.Asset{evaluable(awsDNS), evaluable(gcpDNS)}, nil, "SEC-DNS-1.1", StatePartial, []string{"gcp"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cov, err := NewService(fakeFindings{findings: tt.findings}, &fakeInventory{samples: tt.samples}, reg,
				&fakeConnectors{conns: tt.conns}).Compute(context.Background())
			require.NoError(t, err)
			for _, st := range cov.Controls {
				if st.Control.ID == tt.control {
					require.Equal(t, tt.want, st.State)
					require.Equal(t, tt.want == StatePassing, st.Passing)
					require.Equal(t, tt.staleClouds, nilIfEmpty(st.StaleClouds))
				}
			}
			stale := map[string]bool{}
			for _, ce := range cov.Clouds {
				stale[ce.Provider] = ce.Stale
			}
			require.Contains(t, stale, "aws", "the default response carries the clouds the gate read")
			for _, p := range tt.staleClouds {
				require.True(t, stale[p], p)
			}
			if tt.want == StatePassing {
				require.False(t, stale["aws"])
			}
		})
	}
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

func TestCompute_InventoryErrorIsAnError(t *testing.T) {
	_, err := NewService(fakeFindings{}, &fakeInventory{err: errors.New("ch down")}, checks.Default(), &fakeConnectors{}).Compute(context.Background())
	require.ErrorContains(t, err, "ch down", "an unreadable inventory must not read as 'nothing to assess'")
}
