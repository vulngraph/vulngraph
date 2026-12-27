package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// The tier CIEM computes must reach the posture checks: analyzeIAM stamps it on
// the swept assets in place, before they are hashed, ingested and checked. A
// service account with an allow-only IAM escalation candidate carries a high
// tier, without claiming proven admin. Unread permissions remain unknown.
func TestAnalyzeIAM_TierReachesChecks(t *testing.T) {
	sa := func(id, roles string, meta map[string]string) asset.Asset {
		md := map[string]string{"roles": roles, "roles_complete": "true", "disabled": "false", "sa_last_auth_days": "200"}
		if _, observed := meta["permissions"]; observed {
			md["permissions_complete"] = "true"
		}
		for k, v := range meta {
			md[k] = v
		}
		return asset.Asset{ID: id, Name: id, Type: "gcp_service_account", Provider: asset.ProviderGCP, AccountID: "proj", Metadata: md}
	}
	swept := []asset.Asset{
		sa("writer", "projects/proj/roles/custom", map[string]string{"permissions": "resourcemanager.projects.setIamPolicy"}),
		sa("unread", "roles/iam.serviceAccountTokenCreator", nil),
		sa("owner", "roles/owner", map[string]string{"permissions": "resourcemanager.projects.setIamPolicy", "sa_last_auth_days": "1"}),
	}
	before := asset.ContentHash(swept[0])

	// GCP only: fetchSCPAssets has no AWS account to read, so no store is needed.
	_, res, partial, err := analyzeIAM(context.Background(), nil, nil, swept)
	require.NoError(t, err)
	require.Empty(t, partial)
	require.NotEmpty(t, res.Tiers)
	require.NotEmpty(t, res.ScoredAssets)
	for _, scored := range res.ScoredAssets {
		for _, observed := range swept {
			if observed.ID == scored.ID {
				assert.Equal(t, scored.RiskScore, observed.RiskScore, "score must reach the original observation write")
			}
		}
	}

	assert.Equal(t, "high", swept[0].Metadata["privilege_tier"])
	assert.Equal(t, "ciem:gcp-privesc-01", swept[0].Metadata["privilege_tier_source"])
	assert.Equal(t, "unknown", swept[1].Metadata["privilege_tier"])
	assert.Equal(t, "high", swept[2].Metadata["privilege_tier"])
	assert.NotEqual(t, before, asset.ContentHash(swept[0]), "the tier is part of the content hash, so a tier change re-checks the principal")

	byResource := map[string][]string{}
	for _, f := range checks.Default().Run(swept, time.Now()) {
		byResource[f.ResourceID] = append(byResource[f.ResourceID], f.CheckID)
	}
	assert.NotContains(t, byResource["writer"], "gcp-sa-admin-dormant")
	assert.Contains(t, byResource["writer"], "gcp-sa-unused", "ordinary dormancy remains visible without unsupported admin proof")
	assert.NotContains(t, byResource["unread"], "gcp-sa-admin-dormant", "an unknown tier never proves privilege")
}

// The CIEM analysis runs in the write window and stops when the window ends:
// the sync fails naming the analysis and what ended it, rather than running
// on for hours past its job's hard stop and failing later at whatever step
// next asked Postgres (the load-set marker's Begin).
func TestAnalyzeIAM_StopsWithTheWriteWindow(t *testing.T) {
	now := time.Now()
	wctx, window := openWriteWindow(withHardStop(t.Context(), now.Add(10*time.Millisecond)), now)
	defer window.close()
	<-wctx.Done()
	swept := []asset.Asset{{ID: "sa", Type: "gcp_service_account", Provider: asset.ProviderGCP, AccountID: "project",
		Metadata: map[string]string{"roles": "roles/owner", "roles_complete": "true", "disabled": "false"}}}
	_, res, _, err := analyzeIAM(wctx, nil, nil, swept)
	require.Error(t, err)
	assert.Empty(t, res.Tiers, "a cut analysis grades nothing")
	assert.Empty(t, swept[0].Metadata["privilege_tier"], "and stamps nothing")
	named := window.name(wctx, err)
	require.ErrorIs(t, named, errSyncHardStop)
	assert.Contains(t, named.Error(), "CIEM analysis stopped")
}

func TestAnalyzeIAM_FingerprintIncludesCurrentScoreWithoutRestampNoise(t *testing.T) {
	observation := func(at time.Time) []asset.Asset {
		return []asset.Asset{{ID: "fingerprint-principal", Type: "gcp_service_account", Provider: asset.ProviderGCP, AccountID: "project",
			DiscoveredAt: at, LastSeen: at, Metadata: map[string]string{
				"roles": "projects/project/roles/custom", "roles_complete": "true", "permissions_complete": "true",
				"permissions": "resourcemanager.projects.setIamPolicy", "disabled": "false",
			}}}
	}
	first := observation(time.Now().Add(-time.Minute))
	_, result, partial, err := analyzeIAM(t.Context(), nil, nil, first)
	require.NoError(t, err)
	require.Empty(t, partial)
	require.NotEmpty(t, result.ScoredAssets)
	require.Positive(t, first[0].RiskScore)
	// Isolate score from the already-stamped tier and all other fields: the
	// old post-fingerprint score write missed exactly this input to the diff.
	withoutScore := append([]asset.Asset(nil), first...)
	withoutScore[0].RiskScore = 0
	require.NotEqual(t, asset.ConnectorFingerprint(withoutScore), asset.ConnectorFingerprint(first))
	require.NotEqual(t, asset.ContentHash(withoutScore[0]), asset.ContentHash(first[0]))
	repeat := observation(time.Now())
	_, _, partial, err = analyzeIAM(t.Context(), nil, nil, repeat)
	require.NoError(t, err)
	require.Empty(t, partial)
	require.Equal(t, asset.ConnectorFingerprint(first), asset.ConnectorFingerprint(repeat))
	require.Equal(t, asset.ContentHash(first[0]), asset.ContentHash(repeat[0]))
}

// scpStore serves aws_scp_set assets and stored principals, failing either read
// on demand.
type scpStore struct {
	scps     []asset.Asset
	prior    []asset.Asset
	scpErr   error
	priorErr error
}

func (s scpStore) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	if len(ids) > 0 && strings.HasPrefix(ids[0], "aws_scp:") {
		return s.scps, s.scpErr
	}
	if s.priorErr != nil {
		return nil, s.priorErr
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []asset.Asset
	for _, a := range s.prior {
		if want[a.ID] {
			out = append(out, a)
		}
	}
	return out, nil
}

const adminPolicy = `[{"name":"admin","type":"identity","document":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"}]`

func awsRole(id string) asset.Asset {
	return asset.Asset{ID: id, Name: id, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "111",
		Metadata: map[string]string{"policies": adminPolicy, "permission_boundary_complete": "true"}}
}

func organizationAsset(t *testing.T, evidence ciem.AWSOrganizationEvidence) asset.Asset {
	evidence.ObservedAt = time.Now()
	t.Helper()
	raw, err := json.Marshal(evidence)
	require.NoError(t, err)
	return asset.Asset{ID: "aws_scp:" + evidence.AccountID, Type: "aws_scp_set", Provider: asset.ProviderAWS, AccountID: evidence.AccountID,
		Metadata: map[string]string{ciem.MetaAWSOrganization: string(raw)}}
}

func memberSCPAsset(t *testing.T, document string) asset.Asset {
	t.Helper()
	return organizationAsset(t, ciem.AWSOrganizationEvidence{
		AccountID: "111", ManagementAccountID: "999", RootID: "r-root", RootSCPStatus: "enabled", Applicability: "member", Complete: true,
		Levels: []ciem.SCPLevel{
			{TargetID: "111", ParentID: "r-root", Complete: true, Policies: []ciem.SCPPolicyDocument{{Document: document}}},
			{TargetID: "r-root", Complete: true, Policies: []ciem.SCPPolicyDocument{{Document: `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`}}},
		},
	})
}

func readOnlySCP(t *testing.T) asset.Asset {
	t.Helper()
	return memberSCPAsset(t, `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`)
}

// fakeOwners names the connector of each account and its latest sync.
type fakeOwners struct {
	accounts map[string]string
	conns    map[string]connector.Connector
}

func (f fakeOwners) AWSConnectorAccounts(context.Context) (map[string]string, error) {
	return f.accounts, nil
}

func (f fakeOwners) Get(_ context.Context, id string) (connector.Connector, error) {
	c, ok := f.conns[id]
	if !ok {
		return connector.Connector{}, errors.New("no such connector")
	}
	return c, nil
}

// A cross-account sts:AssumeRole target another connector read recently, in
// a sync that completed, with a trust policy that refuses the holder, refutes
// the path in the sweep. A stale read, a failed sync or no owner refutes
// nothing.
func TestAnalyzeIAM_OtherConnectorsTrustRefutesAssumeChain(t *testing.T) {
	vendor := "arn:aws:iam::999999999999:role/vendor"
	holder := asset.Asset{ID: "arn:aws:iam::111:role/hopper", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "111",
		Metadata: map[string]string{"permission_boundary_complete": "true",
			"policies": `[{"name":"hop","type":"identity","document":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"` + vendor + `\"}]}"}]`}}
	stored := func(seen time.Time) asset.Asset {
		return asset.Asset{ID: vendor, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "999999999999", LastSeen: seen,
			Metadata: map[string]string{"trust_policy": `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999999999999:role/other"},"Action":"sts:AssumeRole"}]}`}}
	}
	owners := func(status connector.SyncStatus) fakeOwners {
		return fakeOwners{accounts: map[string]string{"999999999999": "conn-vendor"},
			conns: map[string]connector.Connector{"conn-vendor": {ID: "conn-vendor", Enabled: true, SyncStatus: status}}}
	}
	hasChain := func(store scpStore, own accountSyncReader) bool {
		_, res, _, err := analyzeIAM(t.Context(), store, own, []asset.Asset{holder})
		require.NoError(t, err)
		for _, f := range res.Findings {
			if f.RuleID == "aws-privesc-15" {
				return true
			}
		}
		return false
	}
	recent := scpStore{prior: []asset.Asset{stored(time.Now().Add(-time.Hour))}}
	require.True(t, hasChain(scpStore{}, owners(connector.SyncOK)), "an unread target leaves the path unknown")
	require.False(t, hasChain(recent, owners(connector.SyncOK)), "a recent refusing trust its own connector read refutes it")
	require.True(t, hasChain(scpStore{prior: []asset.Asset{stored(time.Now().Add(-48 * time.Hour))}}, owners(connector.SyncOK)),
		"a read older than ciem.ExternalTrustMaxAge refutes nothing")
	require.True(t, hasChain(recent, owners(connector.SyncError)), "a read by a connector whose latest sync failed refutes nothing")
	require.True(t, hasChain(recent, nil), "with no owner to vouch for the read, nothing is refuted")
}

// Failed org reads retain candidates, but do not turn missing restrictions into
// admin proof or a clean finding lifecycle. Holding a prior low tier would also
// conceal a newly granted escalation permission during the failed read.
func TestAnalyzeIAM_SCPReadErrorRetainsCandidatesWithUnknownCoverage(t *testing.T) {
	ctx := context.Background()
	capped := []asset.Asset{awsRole("arn:role/known")}
	_, _, partial, err := analyzeIAM(ctx, scpStore{scps: []asset.Asset{readOnlySCP(t)}}, nil, capped)
	require.NoError(t, err)
	require.Empty(t, partial)
	require.Equal(t, ciem.TierStandard, capped[0].Metadata[ciem.MetaPrivilegeTier])
	require.True(t, ciem.Graded(capped[0]))

	for _, tc := range []struct {
		name    string
		store   scpStore
		partial bool
	}{
		{"successful lookup without a row", scpStore{}, false},
		{"SCP store read failed", scpStore{scpErr: errors.New("ch timeout"), prior: capped}, true},
		{"both reads failed", scpStore{scpErr: errors.New("ch down"), priorErr: errors.New("ch down")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			swept := []asset.Asset{awsRole("arn:role/known"), awsRole("arn:role/new")}
			_, res, partial, err := analyzeIAM(ctx, tc.store, nil, swept)
			require.NoError(t, err)
			require.Equal(t, tc.partial, partial != "")
			if tc.partial {
				require.Contains(t, partial, "service control policies of 1 accounts could not be read", "the note says what CIEM did not read")
				require.Contains(t, partial, "privilege tiers and organization coverage are unknown")
			}
			for _, a := range swept {
				require.Equal(t, ciem.TierUnknown, a.Metadata[ciem.MetaPrivilegeTier])
				require.Equal(t, "false", a.Metadata[ciem.MetaAWSOrganizationComplete])
				require.False(t, ciem.Graded(a))
				_, known := asset.AdminVerdict(a)
				require.False(t, known, "an admin grant under unread SCPs is unknown, never not-admin")
				require.Equal(t, "false", a.Metadata[asset.MetaAdminKnown])
			}
			// The roles hold Allow * on *: unknown SCPs retain their paths (they
			// grade the tier and score the node), but an identity that already
			// grants everything reports only its assume chains out of its
			// account.
			require.NotEmpty(t, res.Paths)
			foundLambda := false
			for _, p := range res.Paths {
				foundLambda = foundLambda || p.Rule.ID == "aws-privesc-17"
			}
			require.True(t, foundLambda, "unknown SCPs retain the Lambda candidate")
			for _, f := range res.Findings {
				require.Contains(t, []string{"aws-privesc-15", "aws-privesc-16"}, f.RuleID)
			}
		})
	}
}

func TestAnalyzeIAM_ObservedOrganizationAndServiceLinkedControls(t *testing.T) {
	full := `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	deny := `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":"iam:PassRole","Resource":"*"}]}`
	for _, tc := range []struct {
		name     string
		roleID   string
		scp      asset.Asset
		passRole bool
		admin    bool
	}{
		{"member cap", "arn:aws:iam::111:role/app", memberSCPAsset(t, deny), false, false},
		{"member unrestricted", "arn:aws:iam::111:role/app", memberSCPAsset(t, full), true, true},
		{"management", "arn:aws:iam::111:role/app", organizationAsset(t, ciem.AWSOrganizationEvidence{AccountID: "111", ManagementAccountID: "111", Applicability: "exempt", Reason: "management", Complete: true}), true, true},
		{"standalone", "arn:aws:iam::111:role/app", organizationAsset(t, ciem.AWSOrganizationEvidence{AccountID: "111", Applicability: "exempt", Reason: "standalone", Complete: true}), true, true},
		{"service linked", "arn:aws:iam::111:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling", memberSCPAsset(t, deny), true, true},
		{"ordinary service role", "arn:aws:iam::111:role/service-role/AWSServiceRoleForAutoScaling", memberSCPAsset(t, deny), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			swept := []asset.Asset{awsRole(tc.roleID)}
			_, result, partial, err := analyzeIAM(context.Background(), scpStore{scps: []asset.Asset{tc.scp}}, nil, swept)
			require.NoError(t, err)
			require.Empty(t, partial)
			require.True(t, ciem.Graded(swept[0]))
			require.Equal(t, tc.admin, swept[0].Metadata[ciem.MetaPrivilegeTier] == ciem.TierAdmin)
			isAdmin, known := asset.AdminVerdict(swept[0])
			require.NotContains(t, swept[0].Metadata, asset.MetaAdminUnlessSCP, "read SCPs are never what leaves the admin signal unknown")
			if tc.admin {
				require.True(t, known, "read SCPs decide the admin signal")
				require.True(t, isAdmin, "the persisted admin signal is the admin tier")
			} else {
				// A Deny of iam:PassRole leaves policy writes and assume routes
				// to admin (ciem.PrivilegeRelevantActions): an unconfirmed admin
				// grant, never "not admin".
				require.False(t, known, "a PassRole Deny does not prove the principal short of admin")
				require.Equal(t, "true", swept[0].Metadata[asset.MetaAdminGrant])
			}
			found := false
			for _, path := range result.Paths {
				if path.Rule.ID == "aws-privesc-11" {
					found = true
				}
			}
			require.Equal(t, tc.passRole, found, "PassRole + EC2 respects principal-specific SCP applicability")
		})
	}
}

// The management connector's sweep carries its own SCP sets, so a store read
// is neither needed nor able to make those accounts partial.
func TestFetchSCPAssets_SkipsAccountsCarryingTheirOwn(t *testing.T) {
	_, remote, err := fetchSCPAssets(context.Background(), scpStore{scpErr: errors.New("unused")},
		[]asset.Asset{awsRole("arn:role/a"), readOnlySCP(t)})
	require.NoError(t, err)
	require.Empty(t, remote)
}

// CIEM findings are re-evaluated only for changed assets, so a change to CIEM
// logic must reach unchanged ones through the backfill fingerprint. The check
// registry's own fingerprint sees none of it.
func TestSyncChecksFingerprint_ChangesWithCIEMLogicVersion(t *testing.T) {
	require.NotEmpty(t, ciem.LogicVersion)
	base := syncChecksFingerprint("registry-fp", "v1")
	require.Equal(t, base, syncChecksFingerprint("registry-fp", "v1"), "stable for identical inputs")
	require.NotEqual(t, base, syncChecksFingerprint("registry-fp", "v2"), "a CIEM logic bump must force a backfill")
	require.NotEqual(t, base, syncChecksFingerprint("other-registry-fp", "v1"), "a registry change must still force one")
	require.NotContains(t, syncChecksFingerprint("registry-fp", "v1"), "|", "the fingerprint is stored between separators")
}

// The worker's backfill fingerprint must carry the CIEM logic version: the
// registry's fingerprint alone sees no CIEM change, so a rule change would
// never reconcile findings on unchanged assets.
func TestSyncWorker_BackfillChecksFingerprintCarriesCIEMLogicVersion(t *testing.T) {
	reg := checks.NewRegistry()
	reg.Register(checks.Check{ID: "test-check-1"})
	w := &SyncWorker{checks: reg}

	got := w.backfillChecksFingerprint()
	require.NotEqual(t, reg.Fingerprint(), got, "the registry fingerprint alone misses CIEM changes")
	require.Equal(t, syncChecksFingerprint(reg.Fingerprint(), ciem.LogicVersion), got)
	require.NotEqual(t, syncChecksFingerprint(reg.Fingerprint(), ciem.LogicVersion+"-next"), got,
		"a CIEM logic version bump must change what the worker compares")

	reg.Register(checks.Check{ID: "test-check-2"})
	require.NotEqual(t, got, w.backfillChecksFingerprint(), "a registry change must still change it")
}

// Work compares and stores the backfill fingerprint, and it needs a database to
// run, so this pins its call site structurally: sync.go reads the fingerprint
// only through backfillChecksFingerprint and never straight from the registry.
func TestSyncWork_UsesTheBackfillChecksFingerprint(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "sync.go", nil, 0)
	require.NoError(t, err)

	var viaMethod, direct int
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "backfillChecksFingerprint":
			viaMethod++
		case "Fingerprint":
			if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "checks" {
				direct++
			}
		}
		return true
	})
	require.Equal(t, 1, viaMethod, "Work must take its backfill fingerprint from backfillChecksFingerprint")
	require.Zero(t, direct, "the registry's own fingerprint misses CIEM logic changes; use backfillChecksFingerprint")
}
