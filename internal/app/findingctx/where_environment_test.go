package findingctx

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// The environment line names its evidence, and an unknown one says exactly
// what was checked — never "naming evidence", which nothing reads.
func TestEnvironmentLine(t *testing.T) {
	cloud := finding.Finding{ID: "f", Source: "aws", ResourceType: "lambda_function", ResourceID: "fn"}
	pkg := pkgFinding()
	with := func(f finding.Finding, env string, c asset.EnvClassification) FindingContext {
		f.Environment = env
		return FindingContext{ContextPack: respond.ContextPack{Finding: f, Provenance: respond.Provenance{Env: c}}}
	}
	for _, tc := range []struct {
		name  string
		fc    FindingContext
		state WhereState
		text  string
	}{
		{"declared on the connector", with(cloud, "staging", asset.EnvClassification{Env: asset.EnvStaging, Source: asset.EnvSourceConnector}),
			WhereKnown, "staging (declared on its connector)"},
		{"declared for the account", with(cloud, "prod", asset.EnvClassification{Env: asset.EnvProd, Source: asset.EnvSourceConnectorAccount}),
			WhereKnown, "prod (declared for its account on the connector)"},
		{"a tag", with(cloud, "dev", asset.EnvClassification{Env: asset.EnvDev, Source: "tag:env"}),
			WhereKnown, "dev (from its env tag)"},
		{"a package placed by its runners", with(pkg, "prod", asset.EnvClassification{Env: asset.EnvUnknown}),
			WhereKnown, "prod (where the workloads and hosts that run it run)"},
		{"live classification before enrichment stored one", with(cloud, "", asset.EnvClassification{Env: asset.EnvDev, Source: "namespace"}),
			WhereKnown, "dev (from its Kubernetes namespace)"},
		{"unknown says what was checked", with(cloud, "unknown", asset.EnvClassification{Env: asset.EnvUnknown}),
			WhereUnknown, "checked " + asset.EnvCheckedEvidence + "; none names one"},
		{"a conflict says so", with(cloud, "unknown", asset.EnvClassification{Env: asset.EnvUnknown, Source: "conflict:tag"}),
			WhereUnknown, "the resource's tags name different environments, so neither is trusted"},
		{"an unknown package names its runners", with(pkg, "unknown", asset.EnvClassification{Env: asset.EnvUnknown}),
			WhereUnknown, "no workload, host or image that runs it has a known environment (from its tags, Kubernetes namespace or a connector declaration), or one that runs it is unclassified or was not read"},
		{"a package's own row never stands in for its runners", with(pkg, "unknown", asset.EnvClassification{Env: asset.EnvDev, Source: asset.EnvSourceConnector}),
			WhereUnknown, "no workload, host or image that runs it has a known environment"},
		{"nor when routing has not placed it", with(pkg, "", asset.EnvClassification{Env: asset.EnvStaging, Source: asset.EnvSourceConnector}),
			WhereUnknown, "not placed yet"},
		{"a placed package names its runners, not its row's source", with(pkg, "staging", asset.EnvClassification{Env: asset.EnvStaging, Source: asset.EnvSourceConnector}),
			WhereKnown, "staging (where the workloads and hosts that run it run)"},
		{"a declared prod against non-prod evidence says so", with(cloud, "unknown", asset.EnvClassification{Env: asset.EnvUnknown, Source: asset.EnvSourceConflictDeclaredProd}),
			WhereUnknown, "its connector declares it prod but its own tags or namespace name another stage"},
		{"not placed yet is not unknown", with(cloud, "", asset.EnvClassification{}),
			WhereUnknown, "not placed yet: enrichment has not classified this finding, or a read it needed failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := environmentLine(tc.fc)
			assert.Equal(t, tc.state, got.State)
			assert.Contains(t, got.Text, tc.text)
			assert.NotContains(t, got.Text, "naming evidence")
		})
	}
	assert.Contains(t, asset.EnvCheckedEvidence, "resource names are not read")
}
