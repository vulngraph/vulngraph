package enrich

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func TestWorkflowRiskDecisions(t *testing.T) {
	tests := []struct {
		name, check string
		ev          workflowEvidence
		floor       int
		class       string
	}{
		{"public privileged", "github-workflow-expression-injection", workflowEvidence{public: true, nonFork: true, target: true}, ThresholdPage, MustFix},
		{"private privileged", "github-workflow-expression-injection", workflowEvidence{private: true, nonFork: true, target: true}, ThresholdHigh, MustFixElevated},
		{"fork with target", "github-workflow-expression-injection", workflowEvidence{public: true, fork: true, target: true}, ThresholdHigh, MustFixElevated},
		{"public without target", "github-workflow-expression-injection", workflowEvidence{public: true, nonFork: true}, ThresholdHigh, MustFixElevated},
		{"private without target", "github-workflow-expression-injection", workflowEvidence{private: true, nonFork: true}, ThresholdPipeline, MustFixRoutine},
		{"private incomplete", "github-workflow-expression-injection", workflowEvidence{private: true, nonFork: true, incomplete: true}, 0, ""},
		{"fork without target", "github-workflow-expression-injection", workflowEvidence{public: true, fork: true}, 0, ""},
		{"fork static declaration", "github-workflow-public-input-cloud-aws", workflowEvidence{public: true, fork: true}, 0, ""},
		{"inert unknown", "github-workflow-expression-injection", workflowEvidence{}, 0, ""},
		{"unpinned privileged", "github-workflow-unpinned-action", workflowEvidence{target: true}, ThresholdHigh, MustFixElevated},
		{"unpinned alone", "github-workflow-unpinned-action", workflowEvidence{public: true, nonFork: true}, 0, ""},
		{"static cloud", "github-workflow-public-input-cloud-aws", workflowEvidence{public: true, nonFork: true}, ThresholdPage, MustFix},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			floor, class, _ := workflowRisk(finding.Finding{CheckID: tt.check}, tt.ev)
			require.Equal(t, tt.floor, floor)
			require.Equal(t, tt.class, class)
		})
	}
	require.True(t, writePermission(`{"contents":"write"}`))
	require.False(t, writePermission(`{"contents":"read"}`))
	require.False(t, writePermission(`not-json`))
}

func TestWorkflowRiskParentTrustAndPrivilege(t *testing.T) {
	e := &batchEstate{pageEstate: newPageEstate()}
	e.rows["repository"] = asset.Asset{ID: "repository", Type: "github_repo", Metadata: map[string]string{"is_fork": "false", "visibility": "public"}}
	e.rows["wf"] = asset.Asset{ID: "wf", Type: "github_workflow", Metadata: map[string]string{"repo": "repository"}}
	e.rows["target"] = asset.Asset{ID: "target", Type: "iam_role", RiskScore: 99}
	e.from["repository"] = []asset.Edge{{SrcID: "repository", DstID: "target", EdgeType: "federated_access", Properties: map[string]string{"provenance": "trust_policy"}}}
	f := finding.Finding{ID: "f", CheckID: "github-workflow-expression-injection", ResourceID: "wf"}
	peer := func(context.Context, []string) (map[string]*peerWitnesses, error) { return nil, nil }
	svc := &Service{safety: e, workflowPeers: peer}
	evaluate := func() (int, string, string) {
		ctx := withPageMemo(t.Context())
		svc.preloadWorkflowRisk(ctx, []finding.Finding{f})
		return svc.workflowRiskFor(ctx, f, e.rows["wf"])
	}
	floor, class, _ := evaluate()
	require.Equal(t, ThresholdHigh, floor)
	require.Equal(t, MustFixElevated, class, "a high risk score is not an identity privilege")
	svc.workflowPeers = func(_ context.Context, ids []string) (map[string]*peerWitnesses, error) {
		out := map[string]*peerWitnesses{}
		for _, id := range ids {
			if id == "target" {
				w := &peerWitnesses{}
				w.add(finding.Finding{ID: "peer", ResourceID: id, Type: "ciem_privesc", CheckID: "technique"})
				out[id] = w
			}
		}
		return out, nil
	}
	floor, class, _ = evaluate()
	require.Equal(t, ThresholdPage, floor)
	require.Equal(t, MustFix, class, "an open escalation finding proves privilege")
	svc.workflowPeers = peer
	for _, tier := range []string{"admin", "can_escalate_to_admin"} {
		a := e.rows["target"]
		a.Metadata = map[string]string{"privilege_tier": tier}
		e.rows["target"] = a
		floor, class, _ = evaluate()
		require.Equal(t, ThresholdPage, floor)
		require.Equal(t, MustFix, class)
	}
	a := e.rows["repository"]
	a.Metadata["visibility"] = "private"
	e.rows["repository"] = a
	floor, class, reason := evaluate()
	require.Equal(t, ThresholdHigh, floor)
	require.Equal(t, MustFixElevated, class)
	require.Equal(t, "private repository workflow with a privileged credential path", reason)
	a.Metadata["visibility"], a.Metadata["is_fork"] = "public", "true"
	e.rows["repository"] = a
	e.from["repository"][0].Properties["provenance"] = "gh_workflow"
	floor, class, _ = evaluate()
	require.Zero(t, floor)
	require.Empty(t, class)
	e.from["repository"][0].Properties["provenance"] = "gh_workflow+trust_policy"
	floor, class, _ = evaluate()
	require.Equal(t, ThresholdHigh, floor)
	require.Equal(t, MustFixElevated, class)
}

func TestWorkflowDegradedEvidenceDoesNotBecomeRoutine(t *testing.T) {
	e := &batchEstate{pageEstate: newPageEstate(), failEdges: true}
	e.rows["wf"] = asset.Asset{ID: "wf", Type: "github_workflow", Metadata: map[string]string{"source_is_fork": "false", "source_visibility": "private"}}
	svc := NewService(nil, nil, nil, WithSafetyProvider(e))
	f := finding.Finding{ID: "f", CheckID: "github-workflow-expression-injection", ResourceID: "wf", ResourceType: "github_workflow"}
	ctx := withPageMemo(t.Context())
	svc.preloadPage(ctx, []finding.Finding{f})
	p, err := svc.prepare(ctx, f, nil)
	require.NoError(t, err)
	require.Contains(t, p.score.Unmeasured, "workflow_risk")
	require.Empty(t, p.finding.MustFixClass)
	require.Contains(t, p.finding.MustFixReason, "could not be read")
	for _, id := range []string{"aws-iam-github-oidc-unscoped-subject", "aws-iam-github-oidc-wildcard-repo"} {
		f.CheckID = id
		p, err = svc.prepare(ctx, f, nil)
		require.NoError(t, err)
		require.Contains(t, p.score.Unmeasured, "workflow_risk")
	}
}

func TestWorkflowOwnerMemoKeyIncludesRepositoryInputs(t *testing.T) {
	a := asset.Asset{ID: "wf", Type: "github_workflow", Metadata: map[string]string{}}
	base := ownerKey(a, nil)
	for _, key := range []string{"repo", "workflow_path", asset.MetaTagsUnknown} {
		a.Metadata[key] = "changed"
		require.NotEqual(t, base, ownerKey(a, nil), key)
		delete(a.Metadata, key)
	}
}

func TestWorkflowDriftReadsAreChunkedAndReusePeers(t *testing.T) {
	e := &batchEstate{pageEstate: newPageEstate()}
	var rows []finding.EnrichmentCheck
	for i := 0; i < finding.EnrichmentCheckLimit+1; i++ {
		id := fmt.Sprintf("workflow-%04d", i)
		e.rows[id] = asset.Asset{ID: id, Type: "github_workflow", Metadata: map[string]string{"source_is_fork": "false", "source_visibility": "public"}}
		rows = append(rows, finding.EnrichmentCheck{ID: id, ResourceID: id, CheckID: "github-workflow-expression-injection"})
	}
	var sizes []int
	peer := func(_ context.Context, ids []string) (map[string]*peerWitnesses, error) {
		sizes = append(sizes, len(ids))
		return nil, nil
	}
	svc := &Service{safety: e, readPeers: peer, workflowPeers: peer}
	got := svc.PeerInputsForChecks(t.Context(), rows)
	require.Len(t, got, len(rows))
	require.Equal(t, []int{finding.EnrichmentCheckLimit, 1}, sizes)
	require.Equal(t, 2, e.reads["edges_out_types_batch"])
}

func TestOIDCRiskDoesNotReadOutgoingEdges(t *testing.T) {
	e := &batchEstate{pageEstate: newPageEstate()}
	e.rows["role"] = asset.Asset{ID: "role", Type: "iam_role", Metadata: map[string]string{"admin": "true"}}
	svc := &Service{safety: e}
	ctx := withPageMemo(t.Context())
	svc.preloadWorkflowRisk(ctx, []finding.Finding{{ID: "f", ResourceID: "role", CheckID: "aws-iam-github-oidc-unscoped-subject"}})
	require.Zero(t, e.reads["edges_out_types_batch"])
}

func TestWorkflowRiskBatchGraph(t *testing.T) {
	e := &batchEstate{pageEstate: newPageEstate()}
	e.rows["wf"] = asset.Asset{ID: "wf", Type: "github_workflow", Metadata: map[string]string{"source_is_fork": "false", "source_visibility": "public"}}
	e.rows["token"] = asset.Asset{ID: "token", Type: "github_app_token_scope", Metadata: map[string]string{"effective_permissions": `{"contents":"read"}`}}
	e.from["wf"] = []asset.Edge{{SrcID: "wf", DstID: "role-a", EdgeType: "federated_access"}, {SrcID: "wf", DstID: "token", EdgeType: "github_workflow_token"}}
	f := finding.Finding{ID: "f", CheckID: "github-workflow-expression-injection", ResourceID: "wf", ResourceType: "github_workflow"}
	svc := &Service{safety: e}
	ctx := withPageMemo(t.Context())
	svc.preloadWorkflowRisk(ctx, []finding.Finding{f, f})
	floor, class, _ := svc.workflowRiskFor(ctx, f, e.rows["wf"])
	require.Equal(t, ThresholdPage, floor)
	require.Equal(t, MustFix, class)
	require.Equal(t, 2, e.reads["by_ids"])
	require.Equal(t, 1, e.reads["edges_out_types_batch"])
	delete(e.from, "wf")
	e.from["wf"] = []asset.Edge{{SrcID: "wf", DstID: "token", EdgeType: "github_workflow_token"}}
	ctx = withPageMemo(t.Context())
	svc.preloadWorkflowRisk(ctx, []finding.Finding{f})
	floor, class, _ = svc.workflowRiskFor(ctx, f, e.rows["wf"])
	require.Equal(t, ThresholdHigh, floor)
	require.Equal(t, MustFixElevated, class)
	e.rows["token"] = asset.Asset{ID: "token", Type: "github_app_token_scope", Metadata: map[string]string{"effective_permissions": `{"contents":"write"}`}}
	ctx = withPageMemo(t.Context())
	svc.preloadWorkflowRisk(ctx, []finding.Finding{f})
	floor, class, _ = svc.workflowRiskFor(ctx, f, e.rows["wf"])
	require.Equal(t, ThresholdPage, floor)
	require.Equal(t, MustFix, class)
}

func TestOIDCRisk(t *testing.T) {
	role := asset.Asset{Metadata: map[string]string{"admin": "true"}}
	floor, class, _ := oidcRisk(finding.Finding{CheckID: "aws-iam-github-oidc-unscoped-subject"}, role)
	require.Equal(t, ThresholdPage, floor)
	require.Equal(t, MustFix, class)
	floor, class, _ = oidcRisk(finding.Finding{CheckID: "aws-iam-github-oidc-unscoped-subject"}, asset.Asset{})
	require.Equal(t, ThresholdPage, floor)
	require.Equal(t, MustFixElevated, class)
	_, class, _ = oidcRisk(finding.Finding{CheckID: "aws-iam-github-oidc-unscoped-subject"}, asset.Asset{RiskScore: 90})
	require.Equal(t, MustFixElevated, class, "a role's own risk score is not proof of its privilege")
	svc := &Service{blast: fixedBlast(mustFixBlastThreshold)}
	floor, class, _ = svc.workflowRiskFor(t.Context(), finding.Finding{CheckID: "aws-iam-github-oidc-unscoped-subject", ResourceID: "role"}, asset.Asset{})
	require.Equal(t, ThresholdPage, floor)
	require.Equal(t, MustFix, class)
	floor, class, _ = oidcRisk(finding.Finding{CheckID: "aws-iam-github-oidc-wildcard-repo"}, role)
	require.Equal(t, ThresholdHigh, floor)
	require.Equal(t, MustFixElevated, class)
}

func TestWorkflowRiskChangeGateTracksTargets(t *testing.T) {
	e := &batchEstate{pageEstate: newPageEstate()}
	e.rows["wf"] = asset.Asset{ID: "wf", Type: "github_workflow", Metadata: map[string]string{"source_is_fork": "false", "source_visibility": "public"}}
	f := finding.Finding{ID: "f", CheckID: "github-workflow-expression-injection", ResourceID: "wf", Source: "cspm", Type: "misconfiguration"}
	peers := func(context.Context, []string) (map[string]*peerWitnesses, error) { return nil, nil }
	svc := &Service{safety: e, readPeers: peers, workflowPeers: peers}
	_, first := svc.PreparePeerScoring(t.Context(), []finding.Finding{f})
	drift := svc.PeerInputsForChecks(t.Context(), []finding.EnrichmentCheck{{ID: f.ID, ResourceID: f.ResourceID, CheckID: f.CheckID, Source: f.Source, Type: f.Type}})
	require.Equal(t, first, drift)
	e.from["wf"] = []asset.Edge{{SrcID: "wf", DstID: "role-a", EdgeType: "federated_access"}}
	bound, second := svc.PreparePeerScoring(t.Context(), []finding.Finding{f})
	prepared := bound.(*Service)
	before := e.reads["by_ids"]
	page := withPageMemo(t.Context())
	prepared.preloadWorkflowRisk(page, []finding.Finding{f})
	require.Equal(t, before, e.reads["by_ids"], "scoring reuses the gate snapshot")
	floor, class, _ := prepared.workflowRiskFor(page, f, e.rows["wf"])
	require.Equal(t, ThresholdPage, floor)
	require.Equal(t, MustFix, class)
	require.NotEqual(t, first[f.ID], second[f.ID])
	drift = svc.PeerInputsForChecks(t.Context(), []finding.EnrichmentCheck{{ID: f.ID, ResourceID: f.ResourceID, CheckID: f.CheckID, Source: f.Source, Type: f.Type}})
	require.Equal(t, second, drift)
}

func TestTokenScopeUsesParentRepositoryPosture(t *testing.T) {
	e := &batchEstate{pageEstate: newPageEstate()}
	e.rows["repository"] = asset.Asset{ID: "repository", Type: "github_repo", Metadata: map[string]string{"is_fork": "false", "visibility": "public"}}
	e.rows["scope"] = asset.Asset{ID: "scope", Type: "github_app_token_scope", Metadata: map[string]string{"repo": "repository"}}
	f := finding.Finding{ID: "f", CheckID: "github-app-key-untrusted-job", ResourceID: "scope", ResourceType: "github_app_token_scope"}
	svc := &Service{safety: e}
	ctx := withPageMemo(t.Context())
	svc.preloadWorkflowRisk(ctx, []finding.Finding{f})
	floor, class, _ := svc.workflowRiskFor(ctx, f, e.rows["scope"])
	require.Equal(t, ThresholdPage, floor)
	require.Equal(t, MustFix, class)
	e.rows["repository"] = asset.Asset{ID: "repository", Type: "github_repo", Metadata: map[string]string{"is_fork": "true", "visibility": "public"}}
	ctx = withPageMemo(t.Context())
	svc.preloadWorkflowRisk(ctx, []finding.Finding{f})
	floor, _, _ = svc.workflowRiskFor(ctx, f, e.rows["scope"])
	require.Zero(t, floor)
}
