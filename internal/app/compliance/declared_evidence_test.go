package compliance

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/checks/benchmarks"
	"github.com/vulngraph/vulngraph/internal/checks/frameworks"
)

// iacFinding is a finding as the GitHub collector raises it for a
// misconfiguration a repository's Terraform or manifests declare: a live
// registry check ID on the github_repo.
func iacFinding(checkID string) finding.Finding {
	return finding.Finding{Source: finding.SourceIaC, CheckID: checkID, ResourceType: "github_repo",
		ResourceID: "ClickHouse/DataflowTemplates"}
}

func statusOf(t *testing.T, cov Coverage, id string) Status {
	t.Helper()
	for _, st := range cov.Controls {
		if st.Control.ID == id {
			return st
		}
	}
	t.Fatalf("control %s missing", id)
	return Status{}
}

// awsAndGitHub is the audited estate: AWS and GitHub connectors and
// inventory, and no GCP, Azure or Kubernetes connector.
func awsAndGitHub(t *testing.T) ([]asset.Asset, *fakeConnectors) {
	t.Helper()
	samples := []asset.Asset{evaluableSample(t, ec2IP), evaluableSample(t, "github-public-repo")}
	return samples, freshFor(samples)
}

// TestCompute_IaCEvidenceNeverFailsAControl: a misconfiguration a repository
// declares (sample Terraform in a fork, a Helm chart) is not evidence of the
// live control. On a cloud with no connector the control stays out of scope;
// on a connected cloud live evidence decides. Either way the declaration is
// reported apart, in DeclaredChecks, never as a failure.
func TestCompute_IaCEvidenceNeverFailsAControl(t *testing.T) {
	samples, conns := awsAndGitHub(t)
	declared := []finding.Finding{
		iacFinding("gcp-gce-public-ip"), iacFinding("gcp-cloudsql-no-ssl"),
		iacFinding("azure-storage-public-blob-access"),
		iacFinding("k8s-cluster-role-wildcard-verbs"), iacFinding("k8s-rbac-secrets-access"),
		iacFinding(ec2IP),
	}
	cov, err := NewService(fakeFindings{findings: declared}, &fakeInventory{samples: samples}, checks.Default(), conns).Compute(context.Background())
	require.NoError(t, err)

	require.Zero(t, cov.Failing, "no live finding, so no control fails")
	for id, check := range map[string]string{
		"CIS-GCP-4.1": "gcp-gce-public-ip", "CIS-GCP-6.2": "gcp-cloudsql-no-ssl", "CIS-AZ-6.5": "azure-storage-public-blob-access",
		"CIS-K8S-5.1": "k8s-cluster-role-wildcard-verbs", "CIS-K8S-5.1.1": "k8s-rbac-secrets-access",
	} {
		st := statusOf(t, cov, id)
		require.Equal(t, StateNotAssessed, st.State, "%s: a cloud with no connector is out of scope, whatever code declares", id)
		require.Empty(t, st.StaleClouds, id)
		require.Equal(t, []string{check}, st.DeclaredChecks, "%s: the declaration is reported apart", id)
	}
	for _, c := range cov.Clouds {
		require.Contains(t, []string{"aws", "github"}, c.Provider, "a declaration does not make a cloud")
	}

	// A connected cloud: live evidence decides, the declaration rides along.
	st := statusOf(t, cov, "CIS-AWS-4.1")
	require.Equal(t, StatePassing, st.State, "the live check evaluated the instances and found nothing")
	require.Equal(t, []string{ec2IP}, st.DeclaredChecks)

	live := append(declared, finding.Finding{Source: "cspm", CheckID: ec2IP, ResourceID: "i-1"})
	cov, err = NewService(fakeFindings{findings: live}, &fakeInventory{samples: samples}, checks.Default(), conns).Compute(context.Background())
	require.NoError(t, err)
	require.Equal(t, StateFailing, statusOf(t, cov, "CIS-AWS-4.1").State, "a live finding still fails it")
	require.Equal(t, 1, cov.Failing)
}

// TestRollup_IaCEvidenceIsDeclaredNotFailing: in the requirement rollup an IaC
// finding neither fails a requirement nor brings its cloud into scope (the
// NIST inflation: Azure and GCP benchmark controls counted failing in an
// AWS-and-GitHub estate). It is listed in DeclaredChecks, in scope or not.
func TestRollup_IaCEvidenceIsDeclaredNotFailing(t *testing.T) {
	ix := frameworks.NewIndex(rollupMatrices())
	est := rollupEstate()
	est.declared = map[string]bool{"az-fail": true, "c-ok": true}

	st := rollupRequirement(frameworks.Requirement{ID: "R", Title: "t", Controls: []string{"aws-b/covered", "az-b/fails"}}, ix, est)
	require.Equal(t, RequirementPassing, st.State, "the Azure control is out of scope; the AWS one passed on live evidence")
	require.Equal(t, []string{"az-b/fails"}, st.OutOfScope)
	require.Empty(t, st.FailingChecks)
	require.Equal(t, []string{"c-ok", "az-fail"}, st.DeclaredChecks)

	st = rollupRequirement(frameworks.Requirement{ID: "R", Title: "t", Controls: []string{"az-b/fails"}}, ix, est)
	require.Equal(t, RequirementUnknown, st.State, "only out-of-scope controls is unknown, never failing")
}

// TestFramework_IaCEvidenceIsDeclaredNotFailing runs the same through the
// service, so the split reaches the rollup from the finding source.
func TestFramework_IaCEvidenceIsDeclaredNotFailing(t *testing.T) {
	bs := []benchmarks.Benchmark{
		{ID: "aws-b", Providers: []string{"aws"}, Controls: []benchmarks.Control{
			{ID: "ec2", Status: benchmarks.StatusCovered, CheckIDs: []string{ec2IP}}}},
		{ID: "gcp-b", Providers: []string{"gcp"}, Controls: []benchmarks.Control{
			{ID: "gce", Status: benchmarks.StatusCovered, CheckIDs: []string{"gcp-gce-public-ip"}}}},
	}
	fws := []frameworks.Framework{{ID: "fw", Name: "FW", Version: "1", Requirements: []frameworks.Requirement{
		{ID: "R1", Title: "gcp only", Controls: []string{"gcp-b/gce"}},
		{ID: "R2", Title: "both", Controls: []string{"aws-b/ec2", "gcp-b/gce"}},
	}}}
	samples, conns := awsAndGitHub(t)
	svc := NewService(fakeFindings{findings: []finding.Finding{iacFinding("gcp-gce-public-ip"), iacFinding(ec2IP)}},
		&fakeInventory{samples: samples}, checks.Default(), conns).WithRequirements(NewCatalog(fws, bs), &fakeOpen{})
	fs, err := svc.Framework(context.Background(), "fw")
	require.NoError(t, err)
	require.Zero(t, fs.Failing)
	require.Equal(t, RequirementUnknown, fs.Requirements[0].State)
	require.Equal(t, []string{"gcp-b/gce"}, fs.Requirements[0].OutOfScope)
	require.Equal(t, []string{"gcp-gce-public-ip"}, fs.Requirements[0].DeclaredChecks)
	require.Equal(t, RequirementPassing, fs.Requirements[1].State)
	require.Equal(t, []string{ec2IP, "gcp-gce-public-ip"}, fs.Requirements[1].DeclaredChecks)
}

// TestCloudsAreOneDefinitionAcrossViews: a cloud's has_inventory and stale
// come from the live inventory, not from which checks a view maps. A
// framework that maps no GitHub check must not call a GitHub estate with
// inventory "no inventory, stale" while the default view calls it fresh.
func TestCloudsAreOneDefinitionAcrossViews(t *testing.T) {
	samples, conns := awsAndGitHub(t)
	inv := &fakeInventory{samples: samples, providers: []string{"aws", "github", "", asset.ProviderUnattributed}}
	svc := NewService(fakeFindings{}, inv, checks.Default(), conns).WithRequirements(serviceCatalog(), &fakeOpen{})

	cov, err := svc.Compute(context.Background())
	require.NoError(t, err)
	fs, err := svc.Framework(context.Background(), "fw")
	require.NoError(t, err)
	require.Equal(t, cov.Clouds, fs.Clouds, "both views read one definition of a cloud's evidence")
	require.Len(t, fs.Clouds, 2, "a provider no connector collects is not a cloud")
	for _, c := range fs.Clouds {
		require.True(t, c.HasInventory, c.Provider)
		require.False(t, c.Stale, c.Provider)
	}

	// No inventory at all for a connected cloud is stale in both views alike.
	inv.providers = []string{"aws"}
	cov, err = svc.Compute(context.Background())
	require.NoError(t, err)
	fs, err = svc.Framework(context.Background(), "fw")
	require.NoError(t, err)
	require.Equal(t, cov.Clouds, fs.Clouds)
	require.Equal(t, CloudEvidence{Provider: "github", Connectors: 1, EvidenceAsOf: syncedAt, Stale: true, StaleReason: StaleNoInventory}, fs.Clouds[1])
}

// erroringProviders reads samples but cannot read which providers have
// inventory.
type erroringProviders struct{ fakeInventory }

func (erroringProviders) Providers(context.Context) ([]string, error) {
	return nil, errors.New("providers read failed")
}

// TestCloudsProvidersErrorIsAnError: an unread provider list is not "no
// inventory": every cloud would read stale and every check unevaluated, or
// out of scope, on a read that simply failed.
func TestCloudsProvidersErrorIsAnError(t *testing.T) {
	samples, conns := awsAndGitHub(t)
	inv := &erroringProviders{fakeInventory{samples: samples}}
	svc := NewService(fakeFindings{}, inv, checks.Default(), conns).WithRequirements(serviceCatalog(), &fakeOpen{})
	_, err := svc.Compute(context.Background())
	require.ErrorContains(t, err, "providers read failed")
	_, err = svc.Frameworks(context.Background())
	require.ErrorContains(t, err, "providers read failed")
}
