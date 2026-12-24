package ciem

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A pattern grant is refuted only over an account whose roles were listed in
// full: without the listing signal, roles nobody enumerated may match it.
// A concrete target needs no listing. A principal whose identity grants
// everything keeps a chain only when it leaves its account.
func TestAssumeChain_RoleListingAndIdentityAdmin(t *testing.T) {
	const acct, other = "111111111111", "222222222222"
	arn := func(account, name string) string { return "arn:aws:iam::" + account + ":role/" + name }
	stmt := func(action, resource string) string {
		return `{\"Effect\":\"Allow\",\"Action\":\"` + action + `\",\"Resource\":\"` + resource + `\"}`
	}
	readS3 := stmt("s3:GetObject", "*")
	allowAll := stmt("*", "*")
	tests := []struct {
		name    string
		source  string // identity policy statements
		listed  bool   // the sweep's roles carry the listing signal
		want    string // "" = no finding (refuted or moot)
		missing string // a not-measured item the unknown must name
	}{
		{name: "pattern over a fully listed account, nothing new reached", source: stmt("sts:AssumeRole", arn(acct, "reader*")) + "," + readS3, listed: true},
		{name: "pattern over an account not listed in full", source: stmt("sts:AssumeRole", arn(acct, "reader*")) + "," + readS3, listed: false,
			want: EscalationUnknown, missing: "the grant on " + arn(acct, "reader*") + " reaches roles in accounts whose roles were not listed in full"},
		{name: "concrete target needs no listing", source: stmt("sts:AssumeRole", arn(acct, "reader")) + "," + readS3, listed: false},
		{name: "identity admin, target in another account", source: allowAll + "," + stmt("sts:AssumeRole", arn(other, "vendor")), listed: true,
			want: EscalationUnknown, missing: "the grant on * reaches roles in accounts whose roles were not listed in full"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reader := roleAsset(arn(acct, "reader"), trustNaming("arn:aws:iam::"+acct+":root", ""), identityPolicy(readS3))
			source := roleAsset(arn(acct, "holder"), nil, identityPolicy(tc.source))
			in := []asset.Asset{reader, source}
			for i := range in {
				in[i].AccountID = acct
				in[i].Metadata["permission_boundary_complete"] = "true"
				if tc.listed {
					in[i].Metadata[MetaAWSRoleListingComplete] = "true"
				}
			}
			in = append(in, orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true}))
			res := AnalyzeIAMAssets(context.Background(), in)
			var got *PrivescFinding
			for i, f := range res.Findings {
				if f.PrincipalID == source.ID && f.RuleID == "aws-privesc-15" {
					got = &res.Findings[i]
				}
			}
			if tc.want == "" {
				require.Nil(t, got, "no finding expected")
				return
			}
			require.NotNil(t, got)
			require.Equal(t, tc.want, got.Escalation)
			require.Contains(t, got.EscalationDetail, tc.missing)
		})
	}
}

// For a holder whose identity grants everything, a target in its own account
// is no gap (moot); one in another account, or not read, still is.
func TestGaps_IdentityAdminSameAccountIsMoot(t *testing.T) {
	const acct, other = "111111111111", "222222222222"
	mine := asset.Asset{ID: "arn:aws:iam::" + acct + ":role/mine", Type: "iam_role", AccountID: acct}
	theirs := asset.Asset{ID: "arn:aws:iam::" + other + ":role/theirs", Type: "iam_role", AccountID: other}
	idx := newProofIndex([]asset.Asset{mine, theirs}, map[string]privilegeTier{}, map[string][]EffectivePermission{})
	holder := "arn:aws:iam::" + acct + ":role/admin"
	pp := pendingProof{rule: "aws-privesc-15", source: holder, sourceAccount: acct, targets: []string{mine.ID}}
	require.NotEmpty(t, pp.gaps(idx), "a non-admin holder: the unread target is a gap")
	idx.identityAdmin[holder] = true
	require.Empty(t, pp.gaps(idx), "an identity admin gains nothing in its own account")
	pp.targets = []string{mine.ID, theirs.ID, "arn:aws:iam::333333333333:role/unread"}
	require.Len(t, pp.gaps(idx), 2, "another account and an unread role stay gaps")
}
