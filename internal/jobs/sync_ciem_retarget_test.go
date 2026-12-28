package jobs

import (
	"context"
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

// retargetRole is a read AWS role with the given identity statements and
// trust policy principal ("" for none).
func retargetRole(name, statements, trusted string) asset.Asset {
	meta := map[string]string{
		"policies":                      `[{"name":"p","type":"identity","document":"{\"Statement\":[` + statements + `]}"}]`,
		"permission_boundary_complete":  "true",
		ciem.MetaAWSRoleListingComplete: "true",
	}
	if trusted != "" {
		meta["trust_policy"] = `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"` + trusted + `"},"Action":"sts:AssumeRole"}]}`
	}
	return asset.Asset{ID: retargetARN(name), Name: name, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: retargetAcct, Metadata: meta}
}

// The live shape: the serve task may call sts:AssumeRole on graph-read-only,
// whose trust policy names only the worker task.
func retargetSweep() (serve, readOnly asset.Asset, all []asset.Asset) {
	serve = retargetRole("serve", `{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"`+retargetARN("graph-read-only")+`\"}`, "")
	readOnly = retargetRole("graph-read-only", `{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}`, retargetARN("worker"))
	bucket := asset.Asset{ID: "bucket-1", Type: "s3_bucket", Provider: asset.ProviderAWS, AccountID: retargetAcct}
	return serve, readOnly, []asset.Asset{serve, readOnly, bucket}
}

// A change to the role a path reaches records its holder's CIEM findings
// again, though the holder did not change: a target whose trust policy now
// refuses the holder changes the holder's verdict, which was recorded only
// when the holder itself changed. An unrelated change records nobody else,
// and a sweep that checked every asset needs no extra targets.
func TestCIEMRecordTargets_ATargetChangeRecordsItsHolders(t *testing.T) {
	serve, readOnly, all := retargetSweep()
	result := ciem.AnalyzeIAMAssets(context.Background(), all)

	targets, retargeted := ciemRecordTargets(all, []asset.Asset{readOnly}, result)
	require.Equal(t, map[string]bool{readOnly.ID: true, serve.ID: true}, targets)
	require.Equal(t, []string{serve.ID}, assetIDsOf(retargeted))

	targets, retargeted = ciemRecordTargets(all, []asset.Asset{all[2]}, result)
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

// A retargeted holder's stale CIEM finding closes once the analysis stops
// raising it, while its check findings, which did not run, are left alone. On
// a partial sweep a finding refuted by a read trust policy alone still
// closes; one the analysis merely did not raise stays withheld.
func TestReconcileCIEMFindings(t *testing.T) {
	serve, _, all := retargetSweep()
	serve.Metadata[ciem.MetaPrivilegeTier] = ciem.TierStandard
	serve.Metadata[ciem.MetaAWSOrganizationComplete] = "true" // graded: the CIEM verdict concludes
	all[0] = serve
	p15 := dbutil.DeterministicID("aws-privesc-15", serve.ID)
	stored := func() *fakeLifecycler {
		return &fakeLifecycler{stored: []finding.Finding{
			{ID: p15, Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-15", ResourceID: serve.ID},
			{ID: "p16", Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-16", ResourceID: serve.ID},
			{ID: "cspm-1", Source: "cspm", Type: "misconfiguration", ResourceID: serve.ID}, // no check id: any reconcile that read it would close it
		}}
	}
	refused := ciem.AnalysisResult{RefusedByTrust: []ciem.EscalationPair{{Source: serve.ID, Target: "aws-privesc-15"}}}
	recordedFor := map[string]bool{serve.ID: true}

	svc := stored()
	reconcileCIEMFindings(context.Background(), svc, checks.Default(), all, recordedFor, []asset.Asset{serve}, refused, nil, false)
	require.ElementsMatch(t, []string{p15, "p16"}, resolvedIDs(svc.resolved), "only CIEM's silence is read on a retargeted holder")

	svc = stored()
	reconcileCIEMFindings(context.Background(), svc, checks.Default(), all, recordedFor, []asset.Asset{serve}, refused, nil, true)
	require.Equal(t, []string{p15}, resolvedIDs(svc.resolved), "on a partial sweep only the trust-refuted finding closes")

	svc = stored()
	reconcileCIEMFindings(context.Background(), svc, checks.Default(), all, map[string]bool{}, nil, refused, nil, true)
	require.Empty(t, svc.resolved, "a principal whose findings were not recorded this sweep closes nothing")

	svc = stored()
	reconcileCIEMFindings(context.Background(), svc, checks.Default(), all, recordedFor, nil, refused, map[string]bool{p15: true}, true)
	require.Empty(t, svc.resolved, "a finding emitted again stays open")
}

// An edge into a role whose read trust refuses the holder is retired on a
// sweep that cannot retire in full (partial, a region gap): the refusal is
// what was read. A pair the sweep built again (a path that needs no trust),
// an instance-targeted edge and a failed read retire nothing.
func TestWriteEscalationEdges_RetiresRefusedEdgesOnAnIncompleteSweep(t *testing.T) {
	input := []asset.Asset{{ID: "serve", Type: "iam_role"}, {ID: "read-only", Type: "iam_role"}, {ID: "admin", Type: "iam_role"}}
	ssm := escalation("serve", "instance-role")
	ssm.Properties["rule"] = "aws-privesc-19"
	stored := []asset.Edge{escalation("serve", "read-only"), escalation("serve", "admin"), ssm}
	result := ciem.AnalysisResult{
		Paths: []ciem.PrivescResult{
			{SourcePrincipal: "serve", TargetPrincipals: []string{"admin"}, Rule: ciem.PrivescRule{ID: "aws-privesc-01"}},
		},
		Refused: []ciem.EscalationPair{{Source: "serve", Target: "read-only"}, {Source: "serve", Target: "admin"}, {Source: "serve", Target: "instance-role"}},
	}
	start := time.Unix(1_700_000_000, 0)

	store := &fakeEscalationStore{fakeEdgeSetStore: fakeEdgeSetStore{stored: stored}}
	writeEscalationEdges(t.Context(), store, "c1", input, result, false, start)
	require.Equal(t, []string{"serve>read-only"}, pairs(store.retired))
	require.Equal(t, start, store.before)

	unread := &fakeEscalationStore{fakeEdgeSetStore: fakeEdgeSetStore{stored: stored}, readErr: context.DeadlineExceeded}
	writeEscalationEdges(t.Context(), unread, "c1", input, result, false, start)
	require.Empty(t, unread.retired)
}
