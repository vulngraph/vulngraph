package ciem

import (
	"testing"
	"time"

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

	// serve's own policies were read in full, so its edge set is complete and
	// a stored edge into graph-read-only is stale; the roles whose policies
	// were not read are no edge source, so nothing of theirs is retired.
	require.Contains(t, res.EdgeSources, serve.ID)
	require.NotContains(t, res.EdgeSources, locked.ID)
	require.NotContains(t, res.EdgeSources, open.ID)

	// The refusal is named, so a sweep that could not retire serve's edges
	// in full still retires that one; the path is not refuted by trust
	// alone, as one target admits serve.
	require.Equal(t, []EscalationPair{{Source: serve.ID, Target: arn("graph-read-only")}}, res.Refused)
	require.Empty(t, res.RefusedByTrust)
	// A change to either target re-evaluates serve, whose paths reach both.
	require.Equal(t, []string{serve.ID}, res.SourcesReaching(map[string]bool{arn("graph-read-only"): true}))
	require.Empty(t, res.SourcesReaching(map[string]bool{serve.ID: true}))
}

// A path every target of which refuses the holder raises no finding and is
// refuted by what was read (RefusedByTrust), so its standing finding may close
// on a sweep that missed something else.
func TestAnalyze_PathEveryTargetRefusesIsRefutedByTrust(t *testing.T) {
	const acct = "111111111111"
	arn := func(name string) string { return "arn:aws:iam::" + acct + ":role/" + name }
	locked := roleAsset(arn("graph-read-only"), trustNaming(arn("worker"), ""), "")
	serve := roleAsset(arn("serve"), nil, identityPolicy(
		`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"`+arn("graph-read-only")+`\"}`))
	in := []asset.Asset{locked, serve}
	for i := range in {
		in[i].AccountID = acct
		in[i].Metadata["permission_boundary_complete"] = "true"
		in[i].Metadata[MetaAWSRoleListingComplete] = "true"
	}
	in = append(in, orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true}))

	res := AnalyzeIAMAssets(t.Context(), in)
	for _, f := range res.Findings {
		require.False(t, f.PrincipalID == serve.ID && f.RuleID == "aws-privesc-15", "a refused path raises no finding")
	}
	require.Contains(t, res.Refused, EscalationPair{Source: serve.ID, Target: arn("graph-read-only")})
	require.Contains(t, res.RefusedByTrust, EscalationPair{Source: serve.ID, Target: "aws-privesc-15"})
	require.Equal(t, []string{serve.ID}, res.SourcesReaching(map[string]bool{arn("graph-read-only"): true}))
}

// A holder whose own permissions were not read in full (an IAM user whose
// group policies were not read) is no EdgeSource: an unread group policy may
// grant iam:UpdateAssumeRolePolicy on the same role, which needs no trust,
// or sts:AssumeRole on one that admits it. Its refused targets are not
// named, and its path is not refuted by trust, so neither its edge nor its
// finding is undone by what the trust policy says.
func TestAnalyze_UnreadHolderPermissionsRefuteNothing(t *testing.T) {
	const acct = "111111111111"
	arn := func(name string) string { return "arn:aws:iam::" + acct + ":role/" + name }
	locked := roleAsset(arn("graph-read-only"), trustNaming(arn("worker"), ""), "")
	user := roleAsset("arn:aws:iam::"+acct+":user/deployer", nil, identityPolicy(
		`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"`+arn("graph-read-only")+`\"}`))
	user.Type = "iam_user"
	in := []asset.Asset{locked, user}
	for i := range in {
		in[i].AccountID = acct
		in[i].Metadata["permission_boundary_complete"] = "true"
		in[i].Metadata[MetaAWSRoleListingComplete] = "true"
	}
	in = append(in, orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true}))

	unread := AnalyzeIAMAssets(t.Context(), in)
	require.NotContains(t, unread.EdgeSources, user.ID, "its group policies were not read")
	require.Empty(t, unread.Refused)
	require.Empty(t, unread.RefusedByTrust)
	require.Equal(t, []string{user.ID}, unread.SourcesReaching(map[string]bool{locked.ID: true}), "it is still evaluated again when the target changes")

	in[1].Metadata[MetaGroupPoliciesComplete], in[1].Metadata[MetaGroupPolicies] = "true", "[]"
	read := AnalyzeIAMAssets(t.Context(), in)
	require.Contains(t, read.EdgeSources, user.ID)
	require.Equal(t, []EscalationPair{{Source: user.ID, Target: locked.ID}}, read.Refused)
	require.Equal(t, []EscalationPair{{Source: user.ID, Target: "aws-privesc-15"}}, read.RefusedByTrust)
}

// An sts:AssumeRole path into another connector's role is refuted by that
// connector's recent read of its trust policy, as one in the sweep is: no
// finding, no can_escalate_to edge. A read trust that does not refuse, one read
// too long ago or by a connector whose latest sync failed, or one not read,
// leaves the path unknown, each saying which.
func TestAnalyzeWith_OtherConnectorsTrustRefutes(t *testing.T) {
	const acct, other = "111111111111", "999999999999"
	vendor := "arn:aws:iam::" + other + ":role/vendor"
	holder := "arn:aws:iam::" + acct + ":role/hopper-far"
	source := roleAsset(holder, map[string]string{"permission_boundary_complete": "true"},
		identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"`+vendor+`\"}`))
	source.AccountID = acct
	org := orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true})
	in := []asset.Asset{source, org}
	now := time.Now()
	healthy := func(account string) bool { return account == other }
	reads := func(trust map[string]string, seen time.Time, ok func(string) bool) ExternalReads {
		return ExternalReads{Now: now, SyncHealthy: ok, Principals: []asset.Asset{
			{ID: vendor, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: other, Metadata: trust, LastSeen: seen}}}
	}
	refusingTrust := trustNaming("arn:aws:iam::"+other+":role/someone-else", "")

	refusing := reads(refusingTrust, now.Add(-time.Hour), healthy)
	require.True(t, TrustPolicyRead(refusing.Principals))
	res := AnalyzeIAMAssetsWith(t.Context(), in, refusing)
	for _, f := range res.Findings {
		require.False(t, f.PrincipalID == holder && f.RuleID == "aws-privesc-15", "a recent refusing trust read by its own connector refutes the path")
	}
	edges, _ := EscalationEdges(in, res.Paths)
	require.Empty(t, edges)

	unknown := func(r ExternalReads, want string) {
		t.Helper()
		f := findingFor(t, AnalyzeIAMAssetsWith(t.Context(), in, r), holder, "aws-privesc-15")
		require.Equal(t, EscalationUnknown, f.Escalation)
		require.Contains(t, f.EscalationDetail, want)
	}
	unknown(reads(refusingTrust, now.Add(-30*time.Hour), healthy), vendor+": its trust policy was read 30h0m0s ago, too old to refute")
	unknown(reads(refusingTrust, now.Add(-time.Hour), func(string) bool { return false }),
		vendor+": the connector that read its trust policy did not complete its latest sync")
	unknown(reads(refusingTrust, now.Add(-time.Hour), nil), "did not complete its latest sync")
	unknown(reads(trustNaming(holder, ""), now.Add(-time.Hour), healthy),
		vendor+" is in another account, and its trust policy, read by its own connector, does not refuse")
	unread := reads(map[string]string{}, now, healthy)
	require.False(t, TrustPolicyRead(unread.Principals))
	unknown(unread, vendor+" was not read")
}
