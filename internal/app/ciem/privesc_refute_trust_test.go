package ciem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A kept sts:AssumeRole path (one target unread) writes no can_escalate_to
// edge to the target whose read trust refuses the holder, and does not name
// that target as unmeasured.
func TestAnalyze_RefusingTrustWritesNoEscalationEdge(t *testing.T) {
	const acct = "111111111111"
	arn := func(name string) string { return "arn:aws:iam::" + acct + ":role/" + name }
	locked := roleAsset(arn("graph-read-only"), trustNaming(arn("worker"), ""), "")
	delete(locked.Metadata, "policies")
	open := roleAsset(arn("open"), trustNaming("arn:aws:iam::"+acct+":root", ""), "")
	delete(open.Metadata, "policies")
	serve := roleAsset(arn("serve"), nil, identityPolicy(
		`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":[\"`+arn("graph-read-only")+`\",\"`+arn("open")+`\"]}`))
	in := []asset.Asset{locked, open, serve}
	for i := range in {
		in[i].AccountID = acct
		in[i].Metadata["permission_boundary_complete"] = "true"
		in[i].Metadata[MetaAWSRoleListingComplete] = "true"
	}
	in = append(in, orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true}))

	res := AnalyzeIAMAssets(t.Context(), in)
	f := findingFor(t, res, serve.ID, "aws-privesc-15")
	require.Equal(t, EscalationUnknown, f.Escalation)
	require.NotContains(t, f.EscalationDetail, arn("graph-read-only"), "a refusing trust is no gap")
	require.Contains(t, f.EscalationDetail, arn("open")+": its policies were not read")

	edges, _ := EscalationEdges(in, res.Paths)
	var dsts []string
	for _, e := range edges {
		if e.SrcID == serve.ID {
			dsts = append(dsts, e.DstID)
		}
	}
	require.Equal(t, []string{arn("open")}, dsts)
}
