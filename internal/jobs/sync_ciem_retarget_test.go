package jobs

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const retargetAcct = "111122223333"

func retargetARN(name string) string { return "arn:aws:iam::" + retargetAcct + ":role/" + name }

const assumeReadOnly = `{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"arn:aws:iam::111122223333:role/graph-read-only\"}`

// retargetPrincipal is a read AWS principal with the given identity
// statements and trust policy principal ("" for none).
func retargetPrincipal(typ, id, statements, trusted string) asset.Asset {
	meta := map[string]string{
		"policies":                      `[{"name":"p","type":"identity","document":"{\"Statement\":[` + statements + `]}"}]`,
		"permission_boundary_complete":  "true",
		ciem.MetaAWSRoleListingComplete: "true",
	}
	if trusted != "" {
		meta["trust_policy"] = `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"` + trusted + `"},"Action":"sts:AssumeRole"}]}`
	}
	return asset.Asset{ID: id, Name: id, Type: typ, Provider: asset.ProviderAWS, AccountID: retargetAcct, Metadata: meta}
}

// retargetOrg is the account's organization evidence: a standalone account,
// read in full, so its principals' coverage is known.
func retargetOrg(t *testing.T) asset.Asset {
	t.Helper()
	raw, err := json.Marshal(ciem.AWSOrganizationEvidence{ObservedAt: time.Now(), AccountID: retargetAcct,
		Applicability: "exempt", Reason: "standalone", Complete: true})
	require.NoError(t, err)
	return asset.Asset{ID: "aws_scp:" + retargetAcct, Type: "aws_scp_set", Provider: asset.ProviderAWS, AccountID: retargetAcct,
		Metadata: map[string]string{ciem.MetaAWSOrganization: string(raw)}}
}

// The live shape: the serve task may call sts:AssumeRole on graph-read-only,
// whose trust policy names only the worker task. deployer is an IAM user
// with the same grant whose group policies were not read: one of them may
// hold iam:UpdateAssumeRolePolicy on the role, which needs no trust.
func retargetSweep(t *testing.T) (serve, deployer, readOnly asset.Asset, all []asset.Asset) {
	serve = retargetPrincipal("iam_role", retargetARN("serve"), assumeReadOnly, "")
	deployer = retargetPrincipal("iam_user", "arn:aws:iam::"+retargetAcct+":user/deployer", assumeReadOnly, "")
	readOnly = retargetPrincipal("iam_role", retargetARN("graph-read-only"), `{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}`, retargetARN("worker"))
	bucket := asset.Asset{ID: "bucket-1", Type: "s3_bucket", Provider: asset.ProviderAWS, AccountID: retargetAcct}
	return serve, deployer, readOnly, []asset.Asset{serve, deployer, readOnly, bucket, retargetOrg(t)}
}

// analyzed is the sweep as analyzeIAM leaves it: the analysis, and the
// assets stamped with its coverage and tiers.
func analyzed(t *testing.T, all []asset.Asset) ([]asset.Asset, ciem.AnalysisResult) {
	t.Helper()
	res := ciem.AnalyzeIAMAssets(context.Background(), all)
	ciem.StampAWSOrganizationCoverage(all, res.OrganizationPolicyCoverage)
	ciem.StampTiers(all, res.Tiers)
	return all, res
}

// A change to the role a path reaches records its holder's CIEM findings
// again, though the holder did not change: a target whose trust policy now
// refuses the holder changes the holder's verdict, which was recorded only
// when the holder itself changed. An unrelated change records nobody else,
// and a sweep that checked every asset needs no extra targets.
func TestCIEMRecordTargets_ATargetChangeRecordsItsHolders(t *testing.T) {
	serve, deployer, readOnly, all := retargetSweep(t)
	all, result := analyzed(t, all)

	targets, retargeted := ciemRecordTargets(all, []asset.Asset{readOnly}, result)
	require.Equal(t, map[string]bool{readOnly.ID: true, serve.ID: true, deployer.ID: true}, targets)
	require.ElementsMatch(t, []string{serve.ID, deployer.ID}, assetIDsOf(retargeted))

	targets, retargeted = ciemRecordTargets(all, []asset.Asset{all[3]}, result)
	require.Equal(t, map[string]bool{"bucket-1": true}, targets)
	require.Empty(t, retargeted)

	targets, retargeted = ciemRecordTargets(all, all, result)
	require.Nil(t, targets, "every principal is recorded already")
	require.Empty(t, retargeted)
}

func assetIDsOf(as []asset.Asset) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.ID
	}
	return out
}

// Over the real analysis of the live shape: a retargeted holder's stale CIEM
// finding closes once the analysis stops raising it, while its check
// findings, which did not run, are left alone. On a partial sweep the
// finding a read trust policy refutes closes for serve, whose own
// permissions were read in full, and stays open for deployer, whose unread
// group policies may hold the grant that keeps it.
func TestReconcileCIEMFindings(t *testing.T) {
	serve, deployer, _, all := retargetSweep(t)
	all, result := analyzed(t, all)
	require.Contains(t, result.EdgeSources, serve.ID)
	require.NotContains(t, result.EdgeSources, deployer.ID)
	p15 := dbutil.DeterministicID("aws-privesc-15", serve.ID)
	d15 := dbutil.DeterministicID("aws-privesc-15", deployer.ID)
	for _, f := range ciemFindings(result.Findings, nil, time.Now()) {
		require.NotEqual(t, p15, f.ID, "serve's refused path raises no finding")
	}
	emitted := findingIDs(ciemFindings(result.Findings, nil, time.Now()))
	stored := func() *fakeLifecycler {
		return &fakeLifecycler{stored: []finding.Finding{
			{ID: p15, Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-15", ResourceID: serve.ID},
			{ID: "cspm-1", Source: "cspm", Type: "misconfiguration", ResourceID: serve.ID}, // no check id: any reconcile that read it would close it
			{ID: d15, Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-15", ResourceID: deployer.ID},
		}}
	}
	recordedFor := map[string]bool{serve.ID: true, deployer.ID: true}
	retargeted := []asset.Asset{all[0], all[1]}

	svc := stored()
	reconcileCIEMFindings(context.Background(), svc, checks.Default(), all, recordedFor, retargeted, result, emitted, false)
	require.Equal(t, []string{p15}, resolvedIDs(svc.resolved), "only CIEM's silence is read on a retargeted holder; deployer's finding is emitted again")

	svc = stored()
	reconcileCIEMFindings(context.Background(), svc, checks.Default(), all, recordedFor, retargeted, result, emitted, true)
	require.Equal(t, []string{p15}, resolvedIDs(svc.resolved), "on a partial sweep only the trust-refuted finding of a fully read holder closes")

	svc = stored()
	reconcileCIEMFindings(context.Background(), svc, checks.Default(), all, map[string]bool{}, nil, result, emitted, true)
	require.Empty(t, svc.resolved, "a principal whose findings were not recorded this sweep closes nothing")

	// deployer's path, refuted by the same trust, stays open on a partial
	// sweep even when its finding was not emitted: its own permissions were
	// not read, so the analysis names no refutation for it.
	svc = stored()
	reconcileCIEMFindings(context.Background(), svc, checks.Default(), all, recordedFor, nil, result, map[string]bool{}, true)
	require.Equal(t, []string{p15}, resolvedIDs(svc.resolved))
}

// An edge into a role whose read trust refuses the holder is retired on a
// sweep that cannot retire in full (partial, a region gap): the refusal is
// what was read. Only a fully read holder's edge, stored under a rule that
// needs trust, is retired: deployer's edge (its group policies unread) and an
// edge stored under iam:UpdateAssumeRolePolicy stay, as do a pair the sweep
// built again, an instance-targeted edge, and everything on a failed read.
func TestWriteEscalationEdges_RetiresRefusedEdgesOnAnIncompleteSweep(t *testing.T) {
	serve, deployer, readOnly, all := retargetSweep(t)
	all, result := analyzed(t, all)
	rewrite := escalation(serve.ID, "rewritten")
	rewrite.Properties["rule"] = "aws-privesc-16"
	ssm := escalation(serve.ID, "instance-role")
	ssm.Properties["rule"] = "aws-privesc-19"
	stored := []asset.Edge{escalation(serve.ID, readOnly.ID), escalation(deployer.ID, readOnly.ID), rewrite, ssm}
	result.Refused = append(result.Refused,
		ciem.EscalationPair{Source: serve.ID, Target: "rewritten"}, ciem.EscalationPair{Source: serve.ID, Target: "instance-role"},
		ciem.EscalationPair{Source: deployer.ID, Target: readOnly.ID})
	start := time.Unix(1_700_000_000, 0)

	store := &fakeEscalationStore{fakeEdgeSetStore: fakeEdgeSetStore{stored: stored}}
	writeEscalationEdges(t.Context(), store, "c1", all, result, false, start)
	require.Equal(t, []string{serve.ID + ">" + readOnly.ID}, pairs(store.retired))
	require.Equal(t, start, store.before)

	unread := &fakeEscalationStore{fakeEdgeSetStore: fakeEdgeSetStore{stored: stored}, readErr: context.DeadlineExceeded}
	writeEscalationEdges(t.Context(), unread, "c1", all, result, false, start)
	require.Empty(t, unread.retired)

	built := &fakeEscalationStore{fakeEdgeSetStore: fakeEdgeSetStore{stored: stored}}
	again := result
	again.Paths = append(again.Paths, ciem.PrivescResult{SourcePrincipal: serve.ID, TargetPrincipals: []string{readOnly.ID}, Rule: ciem.PrivescRule{ID: "aws-privesc-16"}})
	writeEscalationEdges(t.Context(), built, "c1", all, again, false, start)
	require.Empty(t, built.retired, "a pair built again through a path that needs no trust stays")
}
