package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func iacStored(id, repo, connector string) finding.Finding {
	return finding.Finding{
		ID: id, Source: iacSource, Type: "misconfiguration", ResourceType: "github_repo", ResourceID: repo, CheckID: "aws-s3-no-versioning",
		Metadata: map[string]string{finding.ProvenanceConnectorKey: connector},
	}
}

func iacScope(repo string) collect.ScopeEnumeration { return iacSourceScope(repo, "terraform") }

func iacSourceScope(repo, source string) collect.ScopeEnumeration {
	return collect.ScopeEnumeration{Scope: repo + "/" + collect.IaCFindingsFamily + "/" + source, Types: []string{collect.IaCFindingType}}
}

// An IaC finding closes as fixed only when its repository's scan was proven
// complete, this connector emitted it, and the scan did not raise it again.
func TestReconcileIaCFindings_ResolvesOnlyOnACompleteScan(t *testing.T) {
	resolved := iacStored("already", "org/app", "conn-a")
	resolved.ResolvedAt = time.Now()
	svc := &fakeLifecycler{stored: []finding.Finding{
		iacStored("fixed", "org/app", "conn-a"),           // resolve
		iacStored("still-there", "org/app", "conn-a"),     // re-emitted
		iacStored("truncated-repo", "org/big", "conn-a"),  // scan not complete
		iacStored("other-connector", "org/app", "conn-b"), // another installation's scan
		{ID: "ghas", Source: "ghas_code_scanning", ResourceType: "github_repo", ResourceID: "org/app",
			Metadata: map[string]string{finding.ProvenanceConnectorKey: "conn-a"}},
		resolved,
	}}

	reconcileIaCFindings(context.Background(), svc, "conn-a",
		[]collect.ScopeEnumeration{iacScope("org/app"), {Scope: "org/big/github:declared-tf", Types: []string{"declared_tf_resource"}}},
		map[string]bool{"still-there": true}, nil)

	require.Equal(t, []string{"fixed"}, resolvedIDs(svc.resolved))
	require.Equal(t, []finding.ResolutionReason{finding.ReasonFixed}, svc.reasons)
}

// A finding from a retired rule falls silent because the rule is gone, not
// because the code changed, so it is not recorded as fixed.
func TestReconcileIaCFindings_RetiredRuleIsNotFixed(t *testing.T) {
	retired := iacStored("old", "org/app", "conn-a")
	retired.CheckID = "iac-tf-sg-open-ingress"
	svc := &fakeLifecycler{stored: []finding.Finding{retired, iacStored("fixed", "org/app", "conn-a")}}

	reconcileIaCFindings(context.Background(), svc, "conn-a", []collect.ScopeEnumeration{iacScope("org/app")}, nil, nil)

	require.ElementsMatch(t, []string{"fixed", "old"}, resolvedIDs(svc.resolved))
	require.Equal(t, []finding.ResolutionReason{finding.ReasonFixed, finding.ReasonProviderClosed}, svc.reasons)
}

// A truncated tree, a capped or unparsable file leaves the repository without
// a claim; with no claim nothing is read and nothing closes.
func TestReconcileIaCFindings_NoClaimResolvesNothing(t *testing.T) {
	svc := &fakeLifecycler{stored: []finding.Finding{iacStored("open", "org/big", "conn-a")}, readErr: errors.New("must not be called")}
	reconcileIaCFindings(context.Background(), svc, "conn-a", nil, nil, nil)
	require.Empty(t, svc.calls)
	require.Empty(t, svc.resolved)
}

// A failed read is not an empty one.
func TestReconcileIaCFindings_ReadErrorResolvesNothing(t *testing.T) {
	svc := &fakeLifecycler{stored: []finding.Finding{iacStored("open", "org/app", "conn-a")}, readErr: errors.New("timeout")}
	reconcileIaCFindings(context.Background(), svc, "conn-a", []collect.ScopeEnumeration{iacScope("org/app")}, nil, nil)
	require.Empty(t, svc.resolved)
}

// A check that went unknown this sweep (encrypted = false became a variable
// with no value) neither raised its finding nor cleared it: the finding stays
// open.
func TestReconcileIaCFindings_UndecidedStaysOpen(t *testing.T) {
	svc := &fakeLifecycler{stored: []finding.Finding{iacStored("went-unknown", "org/app", "conn-a"), iacStored("fixed", "org/app", "conn-a")}}
	reconcileIaCFindings(context.Background(), svc, "conn-a", []collect.ScopeEnumeration{iacScope("org/app")}, nil, []string{"went-unknown"})
	require.Equal(t, []string{"fixed"}, resolvedIDs(svc.resolved))
}

// Each IaC source closes on its own scan: a Helm chart that leaves the
// manifest scan partial does not keep a fixed Terraform finding open, and a
// manifest finding stays open.
func TestReconcileIaCFindings_PerSource(t *testing.T) {
	tf := iacStored("tf", "org/app", "conn-a")
	k8s := iacStored("k8s", "org/app", "conn-a")
	k8s.Metadata[collect.IaCSourceKey] = "kubernetes"
	legacy := iacStored("legacy-tf", "org/app", "conn-a") // no source key: Terraform
	svc := &fakeLifecycler{stored: []finding.Finding{tf, k8s, legacy}}
	reconcileIaCFindings(context.Background(), svc, "conn-a", []collect.ScopeEnumeration{iacScope("org/app")}, nil, nil)
	require.ElementsMatch(t, []string{"tf", "legacy-tf"}, resolvedIDs(svc.resolved))
}

// A module resource recorded under the old address-only ID is now raised
// under its module-qualified ID; the old row closes as provider_closed.
func TestReconcileIaCFindings_LegacyModuleIDIsNotFixed(t *testing.T) {
	old := iacStored("iac:org/app:aws_s3_bucket.b:aws-s3-no-versioning", "org/app", "conn-a")
	old.Metadata["iac_resource"], old.Metadata["iac_file"] = "aws_s3_bucket.b", "modules/data/s3.tf"
	root := iacStored("iac:org/app:aws_s3_bucket.r:aws-s3-no-versioning", "org/app", "conn-a")
	root.Metadata["iac_resource"], root.Metadata["iac_file"] = "aws_s3_bucket.r", "main.tf"
	svc := &fakeLifecycler{stored: []finding.Finding{old, root}}
	reconcileIaCFindings(context.Background(), svc, "conn-a", []collect.ScopeEnumeration{iacScope("org/app")}, nil, nil)
	require.Equal(t, []finding.ResolutionReason{finding.ReasonFixed, finding.ReasonProviderClosed}, svc.reasons)
	require.Equal(t, []string{root.ID, old.ID}, resolvedIDs(svc.resolved))
}
