package ciem

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func scoreOf(t *testing.T, res AnalysisResult, id string) uint8 {
	t.Helper()
	for _, a := range res.ScoredAssets {
		if a.ID == id {
			return a.RiskScore
		}
	}
	require.FailNow(t, "the principal is scored", id)
	return 0
}

// Thousands of roles sharing one wildcard sts:AssumeRole grant scored like a
// proven escalation and saturated the Identity page's "score ≥ 70" preset. A
// rule whose only finding on a principal is an unknown escalation scores at
// most unprovenScoreCap; once the target is read and proven, the full weight.
func TestAnalyze_UnknownEscalationScoresBelowProven(t *testing.T) {
	const acct = "111111111111"
	vendor := "arn:aws:iam::999999999999:role/vendor"
	holder := "arn:aws:iam::" + acct + ":role/hopper"
	source := roleAsset(holder, map[string]string{"permission_boundary_complete": "true"},
		identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"`+vendor+`\"}`))
	source.AccountID = acct
	org := orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true})

	res := AnalyzeIAMAssets(context.Background(), []asset.Asset{source, org})
	require.Equal(t, EscalationUnknown, findingFor(t, res, holder, "aws-privesc-15").Escalation)
	unproven := scoreOf(t, res, holder)
	require.LessOrEqual(t, unproven, uint8(unprovenScoreCap))

	meta := map[string]string{MetaPrivilegeTier: TierAdmin, "policies": "[]", MetaAWSOrganizationComplete: "true"}
	for k, v := range trustNaming(holder, "") {
		meta[k] = v
	}
	res.ResolveExternalTargets([]asset.Asset{{ID: vendor, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "999999999999", Metadata: meta}})
	require.Equal(t, EscalationProven, findingFor(t, res, holder, "aws-privesc-15").Escalation)
	require.Greater(t, scoreOf(t, res, holder), unproven, "a proven escalation outranks the unproven one")
}

// A finding names the policy statement that grants it. Two roles with the same
// managed policy name the same grant, so the check clusters by it; a role
// whose same-named policy says something else names a different one.
func TestAnalyze_FindingsNameTheirGrantingStatement(t *testing.T) {
	const acct = "111111111111"
	shared := `[{"name":"CH-S3","type":"identity","document":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"},{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"arn:aws:iam::*:role/*\"}]}"}]`
	other := `[{"name":"CH-S3","type":"identity","document":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"},{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"arn:aws:iam::*:role/other-*\"}]}"}]`
	role := func(name, policies string) asset.Asset {
		a := roleAsset("arn:aws:iam::"+acct+":role/"+name, map[string]string{"permission_boundary_complete": "true"}, policies)
		a.AccountID = acct
		return a
	}
	a, b, c := role("a", shared), role("b", shared), role("c", other)
	org := orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true})
	res := AnalyzeIAMAssets(context.Background(), []asset.Asset{a, b, c, org})

	ga := findingFor(t, res, a.ID, "aws-privesc-15").GrantedBy
	require.Len(t, ga, 1)
	require.True(t, strings.HasPrefix(ga[0], "CH-S3 statement 2 ("), ga[0])
	require.Equal(t, ga, findingFor(t, res, b.ID, "aws-privesc-15").GrantedBy, "one shared policy is one grant")
	require.NotEqual(t, ga, findingFor(t, res, c.ID, "aws-privesc-15").GrantedBy, "a different statement under the same name is another grant")
}

// A failed read of the targets in other accounts is a gap the finding names,
// not an unproven escalation: it is not capped as one, and its detail says
// the read failed.
func TestAnalyze_UnreadExternalTargetsAreNotUnproven(t *testing.T) {
	const acct = "111111111111"
	vendor := "arn:aws:iam::999999999999:role/vendor"
	holder := "arn:aws:iam::" + acct + ":role/hopper"
	source := roleAsset(holder, map[string]string{"permission_boundary_complete": "true"},
		identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"`+vendor+`\"}`))
	source.AccountID = acct
	org := orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true})

	res := AnalyzeIAMAssets(context.Background(), []asset.Asset{source, org})
	capped := scoreOf(t, res, holder)
	res.ExternalTargetsUnread()
	f := findingFor(t, res, holder, "aws-privesc-15")
	require.Equal(t, EscalationUnknown, f.Escalation)
	require.True(t, f.TargetUnread)
	require.Equal(t, externalTargetsUnreadDetail, f.EscalationDetail)
	require.Greater(t, scoreOf(t, res, holder), capped, "a failed read is not capped as an unproven escalation")
}

// A grant list cut at maxGrantedBy says how many it left out, so it never
// reads as every grant.
func TestGrantingSources_MarksWhatItCut(t *testing.T) {
	var perms []EffectivePermission
	for i := range maxGrantedBy + 2 {
		perms = append(perms, EffectivePermission{Action: "sts:AssumeRole", Resource: "*", Effect: EffectAllow, SourcePolicy: fmt.Sprintf("p%d statement 1 (00000000)", i)})
	}
	got := grantingSources(perms, []string{"sts:AssumeRole"})
	require.Len(t, got, maxGrantedBy+1)
	require.Equal(t, "+2 more", got[maxGrantedBy])
}
