package correlate

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const (
	groupIAMAdminDoc = `{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`
	groupSecretsDoc  = `{"Statement":[{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"*"}]}`
	s3ReadDoc        = `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
)

// groupedUser is userA whose groups were read and hold groupDocs; unread
// marks its group policies not read instead.
func groupedUser(name string, unread bool, own string, groupDocs ...string) asset.Asset {
	u := userA(name, own)
	if unread {
		u.Metadata["group_policies_complete"] = "false"
		delete(u.Metadata, "group_policies")
		return u
	}
	var groups []collectedPolicy
	for _, d := range groupDocs {
		groups = append(groups, collectedPolicy{Name: "group admins: inline", Type: "identity", Document: d})
	}
	raw, _ := json.Marshal(groups)
	u.Metadata["group_policies"] = string(raw)
	return u
}

// What a user's groups grant is part of its effective permissions: the
// allows_action rule names the group policy as the source.
func TestIAMEffectivePermissions_GroupPoliciesGrant(t *testing.T) {
	u := groupedUser("dev", false, s3ReadDoc, groupIAMAdminDoc)
	var fromGroup bool
	for _, e := range iamPermissionEdges(u, nil) {
		require.NotContains(t, e.Properties, "permissions_complete", "a fully read user's edges are not a lower bound")
		if e.Properties["policy_name"] == "group admins: inline" && e.Properties["category"] == "iam-admin" {
			fromGroup = true
		}
	}
	require.True(t, fromGroup, "an iam:* grant through a group is an iam-admin edge")
}

// A user whose groups were not read keeps the edges its own policies give,
// each marked permissions_complete=false: the rest is unknown, not absent.
func TestIAMEffectivePermissions_UnreadGroupsAreALowerBound(t *testing.T) {
	for _, u := range []asset.Asset{
		groupedUser("dev", true, groupIAMAdminDoc),
		func() asset.Asset { // stored before the collector read groups
			u := userA("dev", groupIAMAdminDoc)
			delete(u.Metadata, "group_policies_complete")
			delete(u.Metadata, "group_policies")
			return u
		}(),
	} {
		edges := iamPermissionEdges(u, nil)
		require.NotEmpty(t, edges, "the user's own grant still yields its edges")
		for _, e := range edges {
			require.Equal(t, "false", e.Properties["permissions_complete"])
		}
	}
}

// Secret access through a group is an edge; with the groups unread the own
// grant's edge is marked a lower bound.
func TestSecretAccess_GroupPolicies(t *testing.T) {
	const sec = "arn:aws:secretsmanager:us-east-1:" + acctA + ":secret:db"
	edges := SecretAccess{}.Correlate(NewGraph([]asset.Asset{groupedUser("dev", false, s3ReadDoc, groupSecretsDoc), smSecret(sec)}))
	require.Len(t, edges, 1, "a group's secret grant reaches the secret")
	require.NotContains(t, edges[0].Properties, "permissions_complete")

	unread := SecretAccess{}.Correlate(NewGraph([]asset.Asset{groupedUser("dev", true, groupSecretsDoc), smSecret(sec)}))
	require.Len(t, unread, 1)
	require.Equal(t, "false", unread[0].Properties["permissions_complete"])
}

// A user that may assume an account-trusting role through its group gets the
// edge; a user whose groups were not read keeps the edge its own policies
// give, approximated, and the role's edges say not every principal was read.
func TestIAMCanAssume_AccountRootTrustReadsGroupPolicies(t *testing.T) {
	role := trustingRole(trustRole, acctA, allowAccount(rootA))
	allowAll := scpSetAsset(acctA, adminDoc)

	viaGroup := accountTrustEdges(t, role, allowAll, groupedUser("dev", false, s3ReadDoc, assumeDoc(trustRole)))
	require.Contains(t, viaGroup, "arn:aws:iam::"+acctA+":user/dev")
	require.Equal(t, confidenceHigh, viaGroup["arn:aws:iam::"+acctA+":user/dev"].Properties["confidence"])

	edges := accountTrustEdges(t, role, allowAll, groupedUser("dev", true, assumeDoc(trustRole)), userA("ops", assumeDoc(trustRole)))
	dev := edges["arn:aws:iam::"+acctA+":user/dev"]
	require.Equal(t, confidenceMedium, dev.Properties["confidence"])
	require.Equal(t, "true", dev.Properties["permissions_approximate"])
	require.Equal(t, "false", edges["arn:aws:iam::"+acctA+":user/ops"].Properties["principals_complete"],
		"a principal whose groups were not read may hold the grant: the role's edge set is not complete")
}
