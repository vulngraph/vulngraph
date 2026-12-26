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

// An sts:AssumeRole path into another connector's role is refuted by that
// connector's read of its trust policy, as one in the sweep is: no finding,
// no can_escalate_to edge. A trust it read that does not refuse, or one it did
// not read, leaves the path unknown, and only the unread one says "was not
// read".
func TestAnalyzeWith_OtherConnectorsTrustRefutes(t *testing.T) {
	const acct = "111111111111"
	vendor := "arn:aws:iam::999999999999:role/vendor"
	holder := "arn:aws:iam::" + acct + ":role/hopper-far"
	source := roleAsset(holder, map[string]string{"permission_boundary_complete": "true"},
		identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"`+vendor+`\"}`))
	source.AccountID = acct
	org := orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true})
	in := []asset.Asset{source, org}
	stored := func(trust map[string]string) []asset.Asset {
		return []asset.Asset{{ID: vendor, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "999999999999", Metadata: trust}}
	}

	refusing := stored(trustNaming("arn:aws:iam::999999999999:role/someone-else", ""))
	require.True(t, TrustPolicyRead(refusing))
	res := AnalyzeIAMAssetsWith(t.Context(), in, refusing)
	for _, f := range res.Findings {
		require.False(t, f.PrincipalID == holder && f.RuleID == "aws-privesc-15", "a refusing trust read by its own connector refutes the path")
	}
	edges, _ := EscalationEdges(in, res.Paths)
	require.Empty(t, edges)

	admitting := stored(trustNaming(holder, ""))
	f := findingFor(t, AnalyzeIAMAssetsWith(t.Context(), in, admitting), holder, "aws-privesc-15")
	require.Equal(t, EscalationUnknown, f.Escalation)
	require.Contains(t, f.EscalationDetail, vendor+" is in another account, and its trust policy, read by its own connector, does not refuse")

	unread := stored(map[string]string{})
	require.False(t, TrustPolicyRead(unread))
	f = findingFor(t, AnalyzeIAMAssetsWith(t.Context(), in, unread), holder, "aws-privesc-15")
	require.Equal(t, EscalationUnknown, f.Escalation)
	require.Contains(t, f.EscalationDetail, vendor+" was not read")
}
