package correlate

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const (
	testOIDCProvider = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/ABC123"
	testOIDCIssuer   = "https://oidc.eks.eu-west-1.amazonaws.com/id/ABC123"
)

// irsaTrustPolicy renders the trust policy AWS actually writes for an IRSA role.
func irsaTrustPolicy(provider string, subs ...string) string {
	var sub any = subs
	if len(subs) == 1 {
		sub = subs[0]
	}
	doc, err := json.Marshal(map[string]any{
		"Version": "2012-10-17",
		"Statement": map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Federated": provider},
			"Action":    "sts:AssumeRoleWithWebIdentity",
			"Condition": map[string]any{
				"StringEquals": map[string]any{
					"oidc.eks.eu-west-1.amazonaws.com/id/ABC123:sub": sub,
					"oidc.eks.eu-west-1.amazonaws.com/id/ABC123:aud": "sts.amazonaws.com",
				},
			},
		},
	})
	if err != nil {
		panic(err)
	}
	policies, err := json.Marshal([]map[string]string{{"type": "trust", "document": string(doc)}})
	if err != nil {
		panic(err)
	}
	return string(policies)
}

func irsaRole(arn, provider string, subs ...string) asset.Asset {
	return asset.Asset{ID: arn, Type: "iam_role", Metadata: map[string]string{
		"federated_provider": provider,
		"policies":           irsaTrustPolicy(provider, subs...),
	}}
}

// irsaRoleLike is irsaRole with its subs under StringLike, the only operator
// under which a "*" in a sub is a wildcard.
func irsaRoleLike(arn, provider string, subs ...string) asset.Asset {
	role := irsaRole(arn, provider, subs...)
	role.Metadata["policies"] = strings.Replace(role.Metadata["policies"], "StringEquals", "StringLike", 1)
	return role
}

func eksCluster(name string) asset.Asset {
	return asset.Asset{
		ID: "arn:aws:eks:eu-west-1:111122223333:cluster/" + name, Name: name, Type: "eks_cluster",
		Metadata: map[string]string{"oidc_provider_arn": testOIDCProvider, "oidc_issuer": testOIDCIssuer},
	}
}

func k8sSA(cluster, ns, name string) asset.Asset {
	return asset.Asset{
		ID:   cluster + "/namespace/" + ns + "/serviceaccount/" + name,
		Type: "k8s_service_account",
	}
}

func TestIRSATrust(t *testing.T) {
	t.Run("emits the SA→role edge when both sides are collected", func(t *testing.T) {
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("prod", "payments", "api"),
			irsaRole("arn:aws:iam::111122223333:role/payments-api", testOIDCProvider, "system:serviceaccount:payments:api"),
		})
		edges := IRSATrust{}.Correlate(g)
		require.Len(t, edges, 1)
		e := edges[0]
		require.Equal(t, "prod/namespace/payments/serviceaccount/api", e.SrcID)
		require.Equal(t, "k8s_service_account", e.SrcType)
		require.Equal(t, "arn:aws:iam::111122223333:role/payments-api", e.DstID)
		require.Equal(t, "iam_role", e.DstType)
		require.Equal(t, EdgeFederatedAccess, e.EdgeType)
		require.Equal(t, "eks_irsa", e.Properties["trust_type"])
		require.Equal(t, "system:serviceaccount:payments:api", e.Properties["subject"])
	})

	t.Run("joins across a cluster_name the trust policy cannot know", func(t *testing.T) {
		// The k8s connector's cluster segment is operator-supplied and need not
		// equal the EKS cluster name — which is exactly why no ID may be MINTED
		// from the AWS side. A unique namespace/name suffix still resolves.
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("example-cluster-blue", "payments", "api"),
			irsaRole("arn:aws:iam::1:role/r", testOIDCProvider, "system:serviceaccount:payments:api"),
		})
		edges := IRSATrust{}.Correlate(g)
		require.Len(t, edges, 1)
		require.Equal(t, "example-cluster-blue/namespace/payments/serviceaccount/api", edges[0].SrcID)
	})

	t.Run("prefers the cluster the OIDC provider names when the suffix is ambiguous", func(t *testing.T) {
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("staging", "payments", "api"),
			k8sSA("prod", "payments", "api"),
			irsaRole("arn:aws:iam::1:role/r", testOIDCProvider, "system:serviceaccount:payments:api"),
		})
		edges := IRSATrust{}.Correlate(g)
		require.Len(t, edges, 1)
		require.Equal(t, "prod/namespace/payments/serviceaccount/api", edges[0].SrcID)
	})

	t.Run("an unresolvable ambiguity emits nothing", func(t *testing.T) {
		// Same namespace/name in two clusters, neither named by the provider: a
		// guess here is a fabricated attack path across a cluster boundary.
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("blue", "payments", "api"),
			k8sSA("green", "payments", "api"),
			irsaRole("arn:aws:iam::1:role/r", testOIDCProvider, "system:serviceaccount:payments:api"),
		})
		require.Empty(t, IRSATrust{}.Correlate(g))
	})

	t.Run("no edge is minted for an uncollected ServiceAccount", func(t *testing.T) {
		// The most-clusters-uncollected case. A dangling edge would be invisible;
		// a missing one shows up in coverage. See the rule doc.
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("prod", "other", "sa"), // forces a non-empty SA index
			irsaRole("arn:aws:iam::1:role/r", testOIDCProvider, "system:serviceaccount:payments:api"),
		})
		require.Empty(t, IRSATrust{}.Correlate(g))
	})

	t.Run("a wildcard subject links every SA it matches in the issuing cluster", func(t *testing.T) {
		// payments:* really does let every payments SA assume the role.
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("prod", "payments", "api"),
			k8sSA("prod", "payments", "worker"),
			k8sSA("prod", "billing", "api"),
			k8sSA("staging", "payments", "api"),
			irsaRoleLike("arn:aws:iam::1:role/r", testOIDCProvider, "system:serviceaccount:payments:*"),
		})
		var srcs []string
		for _, e := range (IRSATrust{}).Correlate(g) {
			srcs = append(srcs, e.SrcID)
			require.Equal(t, "system:serviceaccount:payments:*", e.Properties["subject"])
		}
		require.ElementsMatch(t, []string{
			"prod/namespace/payments/serviceaccount/api",
			"prod/namespace/payments/serviceaccount/worker",
		}, srcs)
	})

	t.Run("a wildcard across ambiguous unnamed clusters emits nothing", func(t *testing.T) {
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("blue", "payments", "api"),
			k8sSA("green", "payments", "api"),
			irsaRoleLike("arn:aws:iam::1:role/r", testOIDCProvider, "system:serviceaccount:payments:*"),
		})
		require.Empty(t, IRSATrust{}.Correlate(g))
	})

	t.Run("a wildcard resolves in a single differently-named cluster", func(t *testing.T) {
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("blue", "payments", "api"),
			irsaRoleLike("arn:aws:iam::1:role/r", testOIDCProvider, "system:serviceaccount:*"),
		})
		edges := IRSATrust{}.Correlate(g)
		require.Len(t, edges, 1)
		require.Equal(t, "blue/namespace/payments/serviceaccount/api", edges[0].SrcID)
	})

	t.Run("a non-EKS federated provider is ignored", func(t *testing.T) {
		// GitHub Actions OIDC is FederationTrust's job; attributing its subjects
		// to a ServiceAccount would invent a trust that does not exist.
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("prod", "payments", "api"),
			irsaRole("arn:aws:iam::1:role/r",
				"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com",
				"system:serviceaccount:payments:api"),
		})
		require.Empty(t, IRSATrust{}.Correlate(g))
	})

	t.Run("subjects are attributed per statement, not per role", func(t *testing.T) {
		// A role federating two providers must not lend one provider's subjects
		// to the other. Two statements, one EKS and one GitHub, each with its own
		// sub — only the EKS one may produce an edge.
		trust := `{"Version":"2012-10-17","Statement":[
			{"Effect":"Allow","Principal":{"Federated":"` + testOIDCProvider + `"},
			 "Condition":{"StringEquals":{"oidc.eks.eu-west-1.amazonaws.com/id/ABC123:sub":"system:serviceaccount:payments:api"}}},
			{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
			 "Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"system:serviceaccount:payments:worker"}}}]}`
		policies, err := json.Marshal([]map[string]string{{"type": "trust", "document": trust}})
		require.NoError(t, err)

		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("prod", "payments", "api"),
			k8sSA("prod", "payments", "worker"),
			{ID: "arn:aws:iam::1:role/r", Type: "iam_role", Metadata: map[string]string{
				"federated_provider": testOIDCProvider, "policies": string(policies)}},
		})
		edges := IRSATrust{}.Correlate(g)
		require.Len(t, edges, 1)
		require.Equal(t, "prod/namespace/payments/serviceaccount/api", edges[0].SrcID)
	})

	t.Run("a Deny statement grants nothing", func(t *testing.T) {
		trust := `{"Statement":{"Effect":"Deny","Principal":{"Federated":"` + testOIDCProvider + `"},
			"Condition":{"StringEquals":{"oidc.eks.eu-west-1.amazonaws.com/id/ABC123:sub":"system:serviceaccount:payments:api"}}}}`
		policies, err := json.Marshal([]map[string]string{{"type": "trust", "document": trust}})
		require.NoError(t, err)
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("prod", "payments", "api"),
			{ID: "arn:aws:iam::1:role/r", Type: "iam_role", Metadata: map[string]string{
				"federated_provider": testOIDCProvider, "policies": string(policies)}},
		})
		require.Empty(t, IRSATrust{}.Correlate(g))
	})

	t.Run("an uncollected cluster leaves the role unattributed", func(t *testing.T) {
		// Without the eks_cluster asset there is no provider→cluster mapping, so
		// the role's federated_provider cannot be recognised as EKS at all.
		g := NewGraph([]asset.Asset{
			k8sSA("prod", "payments", "api"),
			irsaRole("arn:aws:iam::1:role/r", testOIDCProvider, "system:serviceaccount:payments:api"),
		})
		require.Empty(t, IRSATrust{}.Correlate(g))
	})

	t.Run("one role trusting several ServiceAccounts emits one edge each", func(t *testing.T) {
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sSA("prod", "payments", "api"),
			k8sSA("prod", "billing", "cron"),
			irsaRole("arn:aws:iam::1:role/r", testOIDCProvider,
				"system:serviceaccount:payments:api", "system:serviceaccount:billing:cron"),
		})
		edges := IRSATrust{}.Correlate(g)
		require.Len(t, edges, 2)
		srcs := []string{edges[0].SrcID, edges[1].SrcID}
		require.ElementsMatch(t, []string{
			"prod/namespace/payments/serviceaccount/api",
			"prod/namespace/billing/serviceaccount/cron",
		}, srcs)
	})
}

// irsaRoleWithCondition is an IRSA role whose single trust statement carries
// the given Condition block.
func irsaRoleWithCondition(t *testing.T, cond map[string]any) asset.Asset {
	t.Helper()
	stmt := map[string]any{
		"Effect": "Allow", "Principal": map[string]any{"Federated": testOIDCProvider},
		"Action": "sts:AssumeRoleWithWebIdentity",
	}
	if cond != nil {
		stmt["Condition"] = cond
	}
	doc, err := json.Marshal(map[string]any{"Statement": stmt})
	require.NoError(t, err)
	policies, err := json.Marshal([]map[string]string{{"type": "trust", "document": string(doc)}})
	require.NoError(t, err)
	return asset.Asset{ID: "arn:aws:iam::1:role/r", Type: "iam_role", Metadata: map[string]string{
		"federated_provider": testOIDCProvider, "policies": string(policies)}}
}

// The service accounts a trust admits: its matching sub conditions (an
// ...IfExists form included, since every token carries sub), or every SA in
// the issuing cluster when it has none, less the SAs a negated sub keeps out.
func TestIRSATrust_SubOperators(t *testing.T) {
	const subKey = "oidc.eks.eu-west-1.amazonaws.com/id/ABC123:sub"
	const audKey = "oidc.eks.eu-west-1.amazonaws.com/id/ABC123:aud"
	tests := []struct {
		name string
		cond map[string]any
		want []string
	}{
		{"StringLikeIfExists admits like StringLike",
			map[string]any{"StringLikeIfExists": map[string]any{subKey: "system:serviceaccount:payments:*"}},
			[]string{"payments:api", "payments:worker"}},
		{"StringEqualsIfExists admits like StringEquals",
			map[string]any{"StringEqualsIfExists": map[string]any{subKey: "system:serviceaccount:billing:cron"}},
			[]string{"billing:cron"}},
		{"a negated sub alone admits every other SA in the cluster",
			map[string]any{"StringNotEquals": map[string]any{subKey: "system:serviceaccount:payments:api"}},
			[]string{"payments:worker", "billing:cron"}},
		{"a negated like sub keeps out every SA it matches",
			map[string]any{"StringNotLikeIfExists": map[string]any{subKey: "system:serviceaccount:payments:*"}},
			[]string{"billing:cron"}},
		{"a matching sub less a negated one",
			map[string]any{
				"StringLike":      map[string]any{subKey: "system:serviceaccount:payments:*"},
				"StringNotEquals": map[string]any{subKey: "system:serviceaccount:payments:api"},
			},
			[]string{"payments:worker"}},
		{"a negated literal is not a pattern",
			map[string]any{"StringNotEquals": map[string]any{subKey: "system:serviceaccount:payments:*"}},
			[]string{"payments:api", "payments:worker", "billing:cron"}},
		// AWS compares a StringEquals value literally; no ServiceAccount's sub
		// ends in a star character.
		{"a star under StringEquals is not a wildcard",
			map[string]any{"StringEquals": map[string]any{subKey: "system:serviceaccount:payments:*"}},
			nil},
		{"a qualified StringLike is still a pattern",
			map[string]any{"ForAnyValue:StringLike": map[string]any{subKey: "system:serviceaccount:payments:*"}},
			[]string{"payments:api", "payments:worker"}},
		// Conditions of one statement are ANDed: the sub must satisfy both.
		{"a pattern and a literal on sub admit only what satisfies both",
			map[string]any{
				"StringLike":   map[string]any{subKey: "system:serviceaccount:payments:*"},
				"StringEquals": map[string]any{subKey: "system:serviceaccount:payments:api"},
			},
			[]string{"payments:api"}},
		{"a pattern and a literal that no sub satisfies together admit nothing",
			map[string]any{
				"StringLike":   map[string]any{subKey: "system:serviceaccount:payments:*"},
				"StringEquals": map[string]any{subKey: "system:serviceaccount:billing:cron"},
			},
			nil},
		{"a sub that is not a ServiceAccount's admits nothing",
			map[string]any{"StringEquals": map[string]any{subKey: "repo:acme/api:ref:refs/heads/main"}},
			nil},
		{"an aud check alone admits every SA in the cluster",
			map[string]any{"StringEquals": map[string]any{audKey: "sts.amazonaws.com"}},
			[]string{"payments:api", "payments:worker", "billing:cron"}},
		{"no Condition admits every SA in the cluster", nil,
			[]string{"payments:api", "payments:worker", "billing:cron"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewGraph([]asset.Asset{
				eksCluster("prod"),
				k8sSA("prod", "payments", "api"),
				k8sSA("prod", "payments", "worker"),
				k8sSA("prod", "billing", "cron"),
				irsaRoleWithCondition(t, tt.cond),
			})
			var got []string
			for _, e := range (IRSATrust{}).Correlate(g) {
				subject, ok := serviceAccountSubject(asset.Asset{ID: e.SrcID})
				require.True(t, ok)
				got = append(got, subject)
			}
			require.ElementsMatch(t, tt.want, got)
		})
	}
}

// A role names every provider it trusts in its trust statements; the
// collector's federated_provider holds only the first recognised one.
func TestIRSATrust_EveryFederatedProviderIsEvaluated(t *testing.T) {
	const (
		greenProvider = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/GREEN"
		githubOIDC    = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
		roleARN       = "arn:aws:iam::111122223333:role/payments-api"
	)
	green := asset.Asset{ID: "arn:aws:eks:eu-west-1:111122223333:cluster/green", Name: "green", Type: "eks_cluster",
		Metadata: map[string]string{"oidc_provider_arn": greenProvider}}
	statement := func(principal, subKey, sub string) string {
		return `{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":` + principal +
			`},"Condition":{"StringEquals":{"` + subKey + `":"` + sub + `"}}}`
	}
	const (
		blueSub  = "oidc.eks.eu-west-1.amazonaws.com/id/ABC123:sub"
		greenSub = "oidc.eks.eu-west-1.amazonaws.com/id/GREEN:sub"
		saSub    = "system:serviceaccount:payments:api"
	)
	tests := []struct {
		name          string
		firstProvider string
		statements    []string
		want          []string
	}{
		{"two clusters in separate statements", testOIDCProvider,
			[]string{
				statement(`"`+testOIDCProvider+`"`, blueSub, saSub),
				statement(`"`+greenProvider+`"`, greenSub, saSub),
			},
			[]string{"blue/namespace/payments/serviceaccount/api", "green/namespace/payments/serviceaccount/api"}},
		{"two clusters in one statement's principal list", testOIDCProvider,
			[]string{statement(`["`+testOIDCProvider+`","`+greenProvider+`"]`, blueSub, saSub)},
			[]string{"blue/namespace/payments/serviceaccount/api", "green/namespace/payments/serviceaccount/api"}},
		{"a GitHub provider listed first does not hide the cluster", githubOIDC,
			[]string{
				statement(`"`+githubOIDC+`"`, "token.actions.githubusercontent.com:sub", "repo:acme/api:ref:refs/heads/main"),
				statement(`"`+greenProvider+`"`, greenSub, saSub),
			},
			[]string{"green/namespace/payments/serviceaccount/api"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			role := asset.Asset{ID: roleARN, Type: "iam_role", Metadata: map[string]string{
				"federated_provider": tt.firstProvider,
				"trust_policy":       `{"Statement":[` + strings.Join(tt.statements, ",") + `]}`,
			}}
			g := NewGraph([]asset.Asset{
				eksCluster("blue"), green, role,
				k8sSA("blue", "payments", "api"), k8sSA("green", "payments", "api"),
			})
			var got []string
			for _, e := range (IRSATrust{}).Correlate(g) {
				require.Equal(t, roleARN, e.DstID)
				got = append(got, e.SrcID)
			}
			require.ElementsMatch(t, tt.want, got)
		})
	}
}

// irsaRoleStatements is an IRSA role whose trust document holds statements.
func irsaRoleStatements(arn string, statements ...map[string]any) asset.Asset {
	doc, err := json.Marshal(map[string]any{"Statement": statements})
	if err != nil {
		panic(err)
	}
	policies, err := json.Marshal([]map[string]string{{"type": "trust", "document": string(doc)}})
	if err != nil {
		panic(err)
	}
	return asset.Asset{ID: arn, Type: "iam_role", Metadata: map[string]string{
		"federated_provider": testOIDCProvider, "policies": string(policies)}}
}

func k8sClusterAsset(prefix, issuer string) asset.Asset {
	return asset.Asset{ID: prefix + "/cluster", Type: "k8s_cluster", Metadata: map[string]string{"oidc_issuer": issuer}}
}

func TestIRSATrust_DenyStatementExcludesSA(t *testing.T) {
	const subKey = "oidc.eks.eu-west-1.amazonaws.com/id/ABC123:sub"
	allow := map[string]any{
		"Effect": "Allow", "Principal": map[string]any{"Federated": testOIDCProvider},
		"Action":    "sts:AssumeRoleWithWebIdentity",
		"Condition": map[string]any{"StringLike": map[string]any{subKey: "system:serviceaccount:payments:*"}},
	}
	deny := func(principal any, cond map[string]any) map[string]any {
		return map[string]any{"Effect": "Deny", "Principal": principal, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": cond}
	}
	sas := []asset.Asset{eksCluster("prod"), k8sSA("prod", "payments", "api"), k8sSA("prod", "payments", "batch")}
	tests := []struct {
		name string
		deny map[string]any
		want []string
	}{
		{"Deny names one SA", deny("*", map[string]any{"StringEquals": map[string]any{subKey: "system:serviceaccount:payments:batch"}}),
			[]string{"prod/namespace/payments/serviceaccount/api"}},
		{"Deny keeps only one SA", deny(map[string]any{"Federated": testOIDCProvider}, map[string]any{"StringNotEquals": map[string]any{subKey: "system:serviceaccount:payments:api"}}),
			[]string{"prod/namespace/payments/serviceaccount/api"}},
		{"Deny of another provider", deny(map[string]any{"Federated": "arn:aws:iam::1:oidc-provider/other"}, map[string]any{"StringEquals": map[string]any{subKey: "system:serviceaccount:payments:batch"}}),
			[]string{"prod/namespace/payments/serviceaccount/api", "prod/namespace/payments/serviceaccount/batch"}},
		{"Deny with an unmodelled condition is not credited", deny("*", map[string]any{
			"StringEquals": map[string]any{subKey: "system:serviceaccount:payments:batch"},
			"IpAddress":    map[string]any{"aws:SourceIp": "10.0.0.0/8"}}),
			[]string{"prod/namespace/payments/serviceaccount/api", "prod/namespace/payments/serviceaccount/batch"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			role := irsaRoleStatements("arn:aws:iam::111122223333:role/payments", allow, tt.deny)
			var got []string
			for _, e := range (IRSATrust{}).Correlate(NewGraph(append([]asset.Asset{role}, sas...))) {
				got = append(got, e.SrcID)
			}
			slices.Sort(got)
			require.Equal(t, tt.want, got)
		})
	}

	t.Run("an AssumeRole statement grants no federated entry", func(t *testing.T) {
		assume := maps.Clone(allow)
		assume["Action"] = "sts:AssumeRole"
		role := irsaRoleStatements("arn:aws:iam::111122223333:role/payments", assume)
		require.Empty(t, IRSATrust{}.Correlate(NewGraph(append([]asset.Asset{role}, sas...))))
	})
}

func TestIRSATrust_UniqueSuffixFromOtherClusterNotLinked(t *testing.T) {
	const otherIssuer = "https://oidc.eks.eu-west-1.amazonaws.com/id/OTHER999"
	role := irsaRole("arn:aws:iam::1:role/r", testOIDCProvider, "system:serviceaccount:payments:api")

	t.Run("the SA's cluster states a different issuer", func(t *testing.T) {
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sClusterAsset("staging", otherIssuer),
			k8sSA("staging", "payments", "api"),
			role,
		})
		require.Empty(t, IRSATrust{}.Correlate(g))
	})

	t.Run("the issuing cluster is collected under another name", func(t *testing.T) {
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sClusterAsset("blue", testOIDCIssuer),
			k8sSA("blue", "payments", "api"),
			k8sSA("unknown", "other", "sa"),
			role,
		})
		edges := IRSATrust{}.Correlate(g)
		require.Len(t, edges, 1)
		require.Equal(t, "blue/namespace/payments/serviceaccount/api", edges[0].SrcID)
		require.Empty(t, edges[0].Properties["confidence"], "the issuer ties the SA to the cluster")
	})

	t.Run("the issuing cluster is pinned, so a suffix elsewhere is not it", func(t *testing.T) {
		g := NewGraph([]asset.Asset{
			eksCluster("prod"),
			k8sClusterAsset("blue", testOIDCIssuer),
			k8sSA("blue", "other", "sa"),
			k8sSA("unstated", "payments", "api"),
			role,
		})
		require.Empty(t, IRSATrust{}.Correlate(g))
	})

	t.Run("no cluster states the issuer: the unique suffix links at medium confidence", func(t *testing.T) {
		g := NewGraph([]asset.Asset{eksCluster("prod"), k8sSA("example-blue", "payments", "api"), role})
		edges := IRSATrust{}.Correlate(g)
		require.Len(t, edges, 1)
		require.Equal(t, confidenceMedium, edges[0].Properties["confidence"])
	})
}
