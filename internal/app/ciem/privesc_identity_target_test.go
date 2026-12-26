package ciem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func allowActions(actions ...string) []EffectivePermission {
	out := make([]EffectivePermission, 0, len(actions))
	for _, a := range actions {
		out = append(out, EffectivePermission{Action: a, Resource: "*", Effect: EffectAllow})
	}
	return out
}

// A user- or group-target technique is proven on a role only when the role can
// take over a user (and, for a group, put it in that group).
func TestRoleIdentityTargetUnproven(t *testing.T) {
	for _, tc := range []struct {
		name, rule, principal string
		perms                 []EffectivePermission
		want                  string
	}{
		{"role attaches to a user, no takeover", "aws-privesc-03", "iam_role", allowActions("iam:AttachUserPolicy"), roleUserTargetUnproven},
		{"role puts a user policy, no takeover", "aws-privesc-05", "iam_role", allowActions("iam:PutUserPolicy"), roleUserTargetUnproven},
		{"role creates a user, no credentials", "aws-privesc-20", "iam_role", allowActions("iam:CreateUser", "iam:AttachUserPolicy"), roleUserTargetUnproven},
		{"role attaches to a user, mints its key", "aws-privesc-03", "iam_role", allowActions("iam:AttachUserPolicy", "iam:CreateAccessKey"), ""},
		{"role attaches to a user, sets its password", "aws-privesc-03", "iam_role", allowActions("iam:AttachUserPolicy", "iam:UpdateLoginProfile"), ""},
		{"role creates a user with a login", "aws-privesc-20", "iam_role", allowActions("iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateLoginProfile"), ""},
		{"role attaches to a group, no takeover", "aws-privesc-21", "iam_role", allowActions("iam:AttachGroupPolicy"), roleGroupTargetUnproven},
		{"role puts a group policy, takeover but no membership", "aws-privesc-22", "iam_role", allowActions("iam:PutGroupPolicy", "iam:CreateAccessKey"), roleGroupTargetUnproven},
		{"role attaches to a group, membership but no takeover", "aws-privesc-21", "iam_role", allowActions("iam:AttachGroupPolicy", "iam:AddUserToGroup"), roleGroupTargetUnproven},
		{"role attaches to a group, takeover and membership", "aws-privesc-21", "iam_role", allowActions("iam:AttachGroupPolicy", "iam:AddUserToGroup", "iam:CreateLoginProfile"), ""},
		{"role adds a user to a group, no takeover", "aws-privesc-23", "iam_role", allowActions("iam:AddUserToGroup"), roleGroupTargetUnproven},
		{"user attaches to a user", "aws-privesc-03", "iam_user", allowActions("iam:AttachUserPolicy"), ""},
		{"user attaches to a group", "aws-privesc-21", "iam_user", allowActions("iam:AttachGroupPolicy"), ""},
		{"role-target rule on a role", "aws-privesc-04", "iam_role", allowActions("iam:AttachRolePolicy"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, roleIdentityTargetUnproven(tc.rule, tc.principal, tc.perms))
		})
	}
}

// The live shape: a role granted iam:Attach* and iam:Put* on every IAM
// resource, with no user takeover. Its role-target techniques are proven; its
// user- and group-target ones read unknown, not proven.
func TestAnalyze_RoleUserAndGroupTargetsAreUnknown(t *testing.T) {
	role := conditionRole(t, "example-mgmt-role",
		condAllow("iam:AttachUserPolicy", "arn:aws:iam::*:*", nil),
		condAllow("iam:AttachGroupPolicy", "arn:aws:iam::*:*", nil),
		condAllow("iam:AttachRolePolicy", "arn:aws:iam::*:*", nil),
		condAllow("iam:PutRolePolicy", "arn:aws:iam::*:*", nil),
	)
	got := findingsByRule(AnalyzeIAMAssets(t.Context(), []asset.Asset{role}), role.ID)
	for id, want := range map[string]string{"aws-privesc-03": roleUserTargetUnproven, "aws-privesc-21": roleGroupTargetUnproven} {
		f, ok := got[id]
		require.True(t, ok, id)
		require.Equal(t, EscalationUnknown, f.Escalation, id)
		require.Equal(t, want, f.EscalationDetail, id)
	}
	for _, id := range []string{"aws-privesc-04", "aws-privesc-06"} {
		f, ok := got[id]
		require.True(t, ok, id)
		require.Equal(t, EscalationProven, f.Escalation, id)
	}
}
