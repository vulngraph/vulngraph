package correlate

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const (
	acctA     = "111111111111"
	acctB     = "222222222222"
	rootA     = "arn:aws:iam::" + acctA + ":root"
	trustRole = "arn:aws:iam::" + acctA + ":role/deploy"
)

func assumeDoc(resource string) string {
	return fmt.Sprintf(`{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":%q}]}`, resource)
}

// trustingRole builds a role in accountID whose trust policy is the given
// statements. Its own identity policies are read and empty.
func trustingRole(id, accountID string, statements ...string) asset.Asset {
	doc := `{"Statement":[`
	for i, st := range statements {
		if i > 0 {
			doc += ","
		}
		doc += st
	}
	doc += `]}`
	return asset.Asset{ID: id, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: accountID,
		Metadata: map[string]string{"trust_policy": doc, "policies": "[]", "permission_boundary_complete": "true"}}
}

func allowAccount(principal string) string {
	return fmt.Sprintf(`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":%q}}`, principal)
}

// verifiedPrincipal is a principal whose identity policies and (absent)
// boundary were read; with an scpSetAsset for its account nothing about its
// permissions is approximated.
func verifiedPrincipal(id, assetType, accountID string, docs ...string) asset.Asset {
	policies := make([]collectedPolicy, 0, len(docs))
	for i, doc := range docs {
		policies = append(policies, collectedPolicy{Name: fmt.Sprintf("p%d", i), Type: "identity", Document: doc})
	}
	raw, _ := json.Marshal(policies)
	meta := map[string]string{"policies": string(raw), "permission_boundary_complete": "true"}
	if assetType == "iam_user" {
		meta["group_policies_complete"], meta["group_policies"] = "true", "[]" // read: in no group
	}
	return asset.Asset{ID: id, Type: assetType, Provider: asset.ProviderAWS, AccountID: accountID, Metadata: meta}
}

func userA(name string, docs ...string) asset.Asset {
	return verifiedPrincipal("arn:aws:iam::"+acctA+":user/"+name, "iam_user", acctA, docs...)
}

// accountTrustEdges returns the rule's edges derived from an account
// delegation, keyed by source.
func accountTrustEdges(t *testing.T, rows ...asset.Asset) map[string]asset.Edge {
	t.Helper()
	out := map[string]asset.Edge{}
	for _, e := range (IAMCanAssume{}).Correlate(NewGraph(rows)) {
		if e.Properties["basis"] != basisAccountRootTrust {
			continue
		}
		require.NotContains(t, out, e.SrcID, "one edge per principal and role")
		require.Equal(t, trustRole, e.DstID)
		require.Equal(t, "iam_role", e.DstType)
		require.Equal(t, EdgeCanAssume, e.EdgeType)
		out[e.SrcID] = e
	}
	return out
}

func TestIAMCanAssume_AccountRootTrustLinksPrincipalsHoldingAssumeRole(t *testing.T) {
	const (
		dev = "arn:aws:iam::" + acctA + ":user/dev"
		ci  = "arn:aws:iam::" + acctA + ":role/ci"
	)
	role := trustingRole(trustRole, acctA, allowAccount(rootA))
	allowAll := scpSetAsset(acctA, adminDoc)
	denyRole := `{"Effect":"Deny","Action":"sts:*","Resource":"` + trustRole + `"}`

	boundedDev := userA("dev", adminDoc)
	bounded, _ := json.Marshal([]collectedPolicy{
		{Name: "admin", Type: "identity", Document: adminDoc},
		{Name: "cap", Type: "boundary", Document: `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`},
	})
	boundedDev.Metadata["policies"] = string(bounded)

	tests := []struct {
		name string
		rows []asset.Asset
		want map[string]string // properties of the one expected edge; nil means no edge
	}{
		{"policy names the role", []asset.Asset{role, allowAll, userA("dev", assumeDoc(trustRole))},
			map[string]string{"confidence": confidenceHigh, "grant_scope": grantScopeRole, "trusted_account": acctA}},
		{"administrator", []asset.Asset{role, allowAll, userA("dev", adminDoc)},
			map[string]string{"confidence": confidenceHigh, "grant_scope": grantScopeWildcard}},
		{"resource pattern", []asset.Asset{role, allowAll, userA("dev", assumeDoc("arn:aws:iam::"+acctA+":role/dep*"))},
			map[string]string{"confidence": confidenceHigh, "grant_scope": grantScopePattern}},
		{"most specific grant wins", []asset.Asset{role, allowAll, userA("dev", adminDoc, assumeDoc(trustRole))},
			map[string]string{"grant_scope": grantScopeRole}},
		{"iam role as source", []asset.Asset{role, allowAll, verifiedPrincipal(ci, "iam_role", acctA, assumeDoc(trustRole))},
			map[string]string{"confidence": confidenceHigh, "grant_scope": grantScopeRole}},
		{"bare account id", []asset.Asset{trustingRole(trustRole, acctA, allowAccount(acctA)), allowAll, userA("dev", assumeDoc(trustRole))},
			map[string]string{"confidence": confidenceHigh, "trusted_account": acctA}},
		{"cross-account", []asset.Asset{trustingRole(trustRole, acctB, allowAccount(rootA)), allowAll, userA("dev", assumeDoc(trustRole))},
			map[string]string{"confidence": confidenceHigh, "trusted_account": acctA}},

		{"no sts:AssumeRole grant", []asset.Asset{role, allowAll, userA("dev", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`)}, nil},
		{"grant on another role", []asset.Asset{role, allowAll, userA("dev", assumeDoc("arn:aws:iam::"+acctA+":role/other"))}, nil},
		{"explicit deny on the role", []asset.Asset{role, allowAll,
			userA("dev", `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},`+denyRole+`]}`)}, nil},
		{"scp denies sts:AssumeRole", []asset.Asset{role, userA("dev", adminDoc),
			scpSetAsset(acctA, `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":"sts:AssumeRole","Resource":"*"}]}`)}, nil},
		{"permissions boundary without sts", []asset.Asset{role, allowAll, boundedDev}, nil},
		{"principal of an account the role does not trust", []asset.Asset{role, allowAll, scpSetAsset(acctB, adminDoc),
			verifiedPrincipal(dev, "iam_user", acctB, adminDoc)}, nil},
		{"public trust is not expanded", []asset.Asset{
			trustingRole(trustRole, acctA, `{"Effect":"Allow","Action":"sts:AssumeRole","Principal":"*"}`), allowAll, userA("dev", adminDoc)}, nil},
		{"trust denies the principal by name", []asset.Asset{
			trustingRole(trustRole, acctA, allowAccount(rootA), `{"Effect":"Deny","Action":"sts:AssumeRole","Principal":{"AWS":"`+dev+`"}}`),
			allowAll, userA("dev", adminDoc)}, nil},
		{"trust denies the whole account", []asset.Asset{
			trustingRole(trustRole, acctA, allowAccount(rootA), `{"Effect":"Deny","Action":"sts:AssumeRole","Principal":"*"}`),
			allowAll, userA("dev", adminDoc)}, nil},

		{"condition on the grant", []asset.Asset{role, allowAll,
			userA("dev", `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}]}`)},
			map[string]string{"confidence": confidenceMedium, "permissions_approximate": "true"}},
		{"account SCPs not read", []asset.Asset{role, userA("dev", adminDoc)},
			map[string]string{"confidence": confidenceMedium, "permissions_approximate": "true"}},
		{"condition on the trust statement", []asset.Asset{
			trustingRole(trustRole, acctA, `{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+rootA+`"},"Condition":{"StringEquals":{"sts:ExternalId":"x"}}}`),
			allowAll, userA("dev", adminDoc)},
			map[string]string{"confidence": confidenceMedium, "trust_condition": "unevaluated"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			edges := accountTrustEdges(t, tt.rows...)
			if tt.want == nil {
				require.Empty(t, edges)
				return
			}
			require.Len(t, edges, 1)
			src, srcType := dev, "iam_user"
			if _, ok := edges[ci]; ok {
				src, srcType = ci, "iam_role"
			}
			edge := edges[src]
			require.Equal(t, srcType, edge.SrcType)
			require.Equal(t, "can_assume", edge.Properties["rule"])
			require.Equal(t, edgeOrigin, edge.Properties["origin"])
			for k, v := range tt.want {
				require.Equal(t, v, edge.Properties[k], k)
			}
			if tt.want["confidence"] == confidenceHigh {
				for _, k := range []string{"permissions_approximate", "trust_condition", "principals_capped", "principals_complete"} {
					require.NotContains(t, edge.Properties, k)
				}
			}
		})
	}
}

// An unread principal is unknown, not unable: it gets no invented edge, and the
// edges the role does get say the list is incomplete.
func TestIAMCanAssume_AccountRootTrustMarksUnreadPrincipals(t *testing.T) {
	unread := asset.Asset{ID: "arn:aws:iam::" + acctA + ":user/unread", Type: "iam_user", AccountID: acctA}
	edges := accountTrustEdges(t, trustingRole(trustRole, acctA, allowAccount(rootA)), scpSetAsset(acctA, adminDoc),
		userA("dev", adminDoc), unread)
	require.Len(t, edges, 1)
	require.Equal(t, "false", edges["arn:aws:iam::"+acctA+":user/dev"].Properties["principals_complete"])
	require.Equal(t, confidenceHigh, edges["arn:aws:iam::"+acctA+":user/dev"].Properties["confidence"])
}

// The account-root edge stays, and a principal the policy also names keeps
// its single named edge rather than gaining a second one.
func TestIAMCanAssume_AccountRootTrustKeepsNamedAndAccountEdges(t *testing.T) {
	const dev = "arn:aws:iam::" + acctA + ":user/dev"
	edges := IAMCanAssume{}.Correlate(NewGraph([]asset.Asset{
		trustingRole(trustRole, acctA, allowAccount(rootA), allowAccount(dev)),
		scpSetAsset(acctA, adminDoc), userA("dev", adminDoc), userA("ops", adminDoc),
	}))
	bySrc := map[string][]asset.Edge{}
	for _, e := range edges {
		bySrc[e.SrcID] = append(bySrc[e.SrcID], e)
	}
	require.Len(t, edges, 3)
	require.Equal(t, "aws_account", bySrc[rootA][0].SrcType)
	require.Len(t, bySrc[dev], 1)
	require.NotContains(t, bySrc[dev][0].Properties, "basis")
	require.Equal(t, basisAccountRootTrust, bySrc["arn:aws:iam::"+acctA+":user/ops"][0].Properties["basis"])
}

func TestIAMCanAssume_AccountRootTrustCapKeepsSpecificGrants(t *testing.T) {
	rows := []asset.Asset{trustingRole(trustRole, acctA, allowAccount(rootA)), scpSetAsset(acctA, adminDoc)}
	for i := range maxAccountTrustPrincipalsPerRole + 5 {
		rows = append(rows, userA(fmt.Sprintf("admin-%03d", i), adminDoc))
	}
	// Sorts after every administrator, so only its specificity can keep it.
	rows = append(rows, userA("zz-named", assumeDoc(trustRole)), userA("zz-pattern", assumeDoc("arn:aws:iam::"+acctA+":role/*")))

	edges := accountTrustEdges(t, rows...)
	require.Len(t, edges, maxAccountTrustPrincipalsPerRole)
	for _, e := range edges {
		require.Equal(t, "true", e.Properties["principals_capped"], e.SrcID)
	}
	require.Contains(t, edges, "arn:aws:iam::"+acctA+":user/zz-named")
	require.Contains(t, edges, "arn:aws:iam::"+acctA+":user/zz-pattern")
	require.Contains(t, edges, "arn:aws:iam::"+acctA+":user/admin-097")
	require.NotContains(t, edges, "arn:aws:iam::"+acctA+":user/admin-098")

	// The kept set does not depend on input order.
	reversed := append([]asset.Asset(nil), rows...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	require.Equal(t, edges, accountTrustEdges(t, reversed...))
}

// Each delegated account is evaluated once, however many roles trust it.
func TestAccountTrustIndex_EvaluatesAnAccountOnce(t *testing.T) {
	rows := []asset.Asset{scpSetAsset(acctA, adminDoc), userA("dev", adminDoc)}
	for i := range 20 {
		rows = append(rows, trustingRole(fmt.Sprintf("arn:aws:iam::%s:role/r%d", acctA, i), acctA, allowAccount(rootA)))
	}
	g := NewGraph(rows)
	idx := newAccountTrustIndex(g)
	for _, role := range g.IAMRoles() {
		require.Len(t, idx.edges(role, true), 1)
	}
	require.Len(t, idx.evaluated, 1)
}

func TestIAMCanAssume_AccountRootTrustStagedAndPartial(t *testing.T) {
	const otherRole = "arn:aws:iam::" + acctB + ":role/cross"
	rows := []asset.Asset{
		scpSetAsset(acctA, adminDoc),
		trustingRole(trustRole, acctA, allowAccount(rootA)),
		trustingRole(otherRole, acctB, allowAccount(rootA), allowAccount("arn:aws:iam::"+acctA+":user/u0")),
		verifiedPrincipal("arn:aws:iam::"+acctA+":role/ci", "iam_role", acctA, assumeDoc(trustRole)),
		{ID: "arn:aws:iam::" + acctA + ":user/unread", Type: "iam_user", AccountID: acctA},
	}
	for i := range 6 {
		rows = append(rows, userA(fmt.Sprintf("u%d", i), adminDoc))
	}
	rules := []Rule{IAMCanAssume{}}
	ctx := context.Background()

	legacy := &fakeWriter{}
	_, err := NewService(fakeLoader{assets: rows}, legacy, rules).Correlate(ctx)
	require.NoError(t, err)
	// deploy: its root, ci and six users. cross: its root, u0 by name, five users.
	require.Len(t, legacy.got, 8+7)

	limits := DefaultStagedViewLimits()
	limits.PageRows = 1
	staged := &fakeWriter{}
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, staged, rules).WithStagedViews(limits).Correlate(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, legacy.got, staged.got)

	matching := func(keep func(asset.Edge) bool) []asset.Edge {
		var out []asset.Edge
		for _, e := range legacy.got {
			if keep(e) {
				out = append(out, e)
			}
		}
		return out
	}
	const u3 = "arn:aws:iam::" + acctA + ":user/u3"
	tests := []struct {
		name    string
		changed string
		want    []asset.Edge
	}{
		// The roles are unchanged: the principal's edges to both must still be
		// recomputed, together with the rest of each role's capped list.
		{"changed principal", u3, matching(func(e asset.Edge) bool { return e.Properties["basis"] == basisAccountRootTrust })},
		// Its account is trusted by nothing, so only its own edges are due: the
		// named ones and those from the unchanged principals of the other account.
		{"changed role", otherRole, matching(func(e asset.Edge) bool { return e.DstID == otherRole })},
		{"changed scp", "aws_scp:" + acctA, matching(func(e asset.Edge) bool { return e.Properties["basis"] == basisAccountRootTrust })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			partial := &fakeWriter{}
			_, err := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, partial, rules).WithStagedViews(limits).
				PartialCorrelate(ctx, []string{tt.changed})
			require.NoError(t, err)
			require.ElementsMatch(t, tt.want, partial.got)
		})
	}
}
