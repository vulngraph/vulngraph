package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

var workflowExploitableChecks = []string{
	"github-workflow-pull-request-target-checkout", "github-workflow-expression-injection",
	"github-workflow-run-fork-artifact", "github-workflow-self-hosted-runner-public-repo",
	"github-app-key-untrusted-job", "github-app-public-input-private-access",
	"github-workflow-public-input-cloud-aws", "github-workflow-public-input-cloud-gcp", "github-workflow-public-input-cloud-azure",
}

func workflowRiskCheck(id string) bool {
	return slices.Contains(workflowExploitableChecks, id) || id == "github-workflow-unpinned-action"
}

func workflowEvidenceCheck(id string) bool {
	return workflowRiskCheck(id) || id == "aws-iam-github-oidc-unscoped-subject" || id == "aws-iam-github-oidc-wildcard-repo"
}

func intrinsicWorkflowTarget(id string) bool {
	return strings.HasPrefix(id, "github-workflow-public-input-cloud-") || id == "github-app-key-untrusted-job" || id == "github-app-public-input-private-access"
}

type workflowEvidence struct {
	fork, nonFork, public, private, target, incomplete bool
}

// preloadWorkflowRisk reads both edge classes and their target rows per page,
// never per finding. Missing rows or failed reads are not privileged evidence.
func (s *Service) preloadWorkflowRisk(ctx context.Context, rows []finding.Finding) {
	if s.preparedWorkflow != nil {
		for _, f := range rows {
			if ev, ok := s.preparedWorkflow[f.ResourceID]; ok {
				pageKeep(ctx, s.safety, "workflow_risk", f.ResourceID, ev)
			}
		}
		return
	}
	b, ok := s.safety.(safetyEdgeBatcher)
	r, assetsOK := s.safety.(seedBatchReader)
	if !ok || !assetsOK {
		return
	}
	var ids []string
	for _, f := range rows {
		if workflowEvidenceCheck(f.CheckID) && f.ResourceID != "" {
			ids = append(ids, f.ResourceID)
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 {
		return
	}
	seeds, err := s.workflowAssets(ctx, r, ids)
	if err != nil {
		return
	}
	byID := map[string]asset.Asset{}
	var repoIDs []string
	for _, a := range seeds {
		byID[a.ID] = a
		if (a.Type == "github_workflow" || a.Type == "github_app_token_scope") && a.Metadata["repo"] != "" {
			repoIDs = append(repoIDs, a.Metadata["repo"])
		}
	}
	var sources []string
	for _, a := range seeds {
		if a.Type == "github_workflow" || a.Type == "github_repo" {
			sources = append(sources, a.ID)
		}
	}
	sources = append(sources, repoIDs...)
	slices.Sort(sources)
	sources = slices.Compact(sources)
	var edges []asset.Edge
	if len(sources) > 0 {
		edges, err = b.EdgesOutTypesBatch(ctx, sources, []string{"federated_access", "github_workflow_token"})
	}
	if err != nil {
		return
	}
	var targetIDs []string
	bySource := make(map[string][]asset.Edge)
	for _, edge := range edges {
		bySource[edge.SrcID] = append(bySource[edge.SrcID], edge)
		targetIDs = append(targetIDs, edge.DstID)
	}
	targetIDs = append(targetIDs, repoIDs...)
	slices.Sort(targetIDs)
	targetIDs = slices.Compact(targetIDs)
	if len(targetIDs) > 0 {
		targets, e := s.workflowAssets(ctx, r, targetIDs)
		if e != nil {
			return
		}
		for _, a := range targets {
			byID[a.ID] = a
		}
	}
	peers := peerSnapshot{resources: make(map[string]*peerWitnesses)}
	if s.workflowPeers != nil {
		var peersIDs []string
		for _, a := range byID {
			if a.Type == "iam_role" || a.Type == "gcp_service_account" {
				peersIDs = append(peersIDs, a.ID)
			}
		}
		slices.Sort(peersIDs)
		peersIDs = slices.Compact(peersIDs)
		var missing []string
		for _, id := range peersIDs {
			if cached, ok := pageCached[peerSnapshot](ctx, s.safety, "workflow_peer", id); ok {
				peers.resources[id] = cached.resources[id]
				if cached.err != nil {
					peers.err = cached.err
				}
			} else {
				missing = append(missing, id)
			}
		}
		for chunk := range slices.Chunk(missing, finding.EnrichmentCheckLimit) {
			peerCtx := ctx
			cancel := func() {}
			if s.timeout > 0 {
				peerCtx, cancel = context.WithTimeout(ctx, s.timeout)
			}
			witnesses, e := s.workflowPeers(peerCtx, chunk)
			cancel()
			if e != nil {
				peers.err = e
			}
			for _, id := range chunk {
				peers.resources[id] = witnesses[id]
				pageKeep(ctx, s.safety, "workflow_peer", id, peerSnapshot{resources: map[string]*peerWitnesses{id: witnesses[id]}, err: e})
			}
		}
	}
	for _, id := range ids {
		a := byID[id]
		meta := a.Metadata
		parent := byID[meta["repo"]]
		forkVal := meta["source_is_fork"]
		if forkVal == "" {
			forkVal = meta["is_fork"]
		}
		if forkVal == "" {
			forkVal = parent.Metadata["is_fork"]
		}
		vis := meta["source_visibility"]
		if vis == "" {
			vis = parent.Metadata["visibility"]
		}
		ps, _ := peers.Peers(ctx, id)
		ev := workflowEvidence{incomplete: a.ID == "" || peers.err != nil, target: (a.Type == "iam_role" || a.Type == "gcp_service_account") && (identityGrantPrivileged(a) || slices.ContainsFunc(ps, func(p finding.Finding) bool { return p.Type == "ciem_privesc" })), fork: forkVal == "true", nonFork: forkVal == "false", public: vis == "public", private: vis == "private" || vis == "internal"}
		if meta["repo"] != "" && parent.ID == "" {
			ev.incomplete = true
		}
		if s.workflowPeers == nil && (a.Type == "iam_role" || a.Type == "gcp_service_account") && !identityGrantPrivileged(a) {
			ev.incomplete = true
		}
		if (a.Type == "github_workflow" || a.Type == "github_app_token_scope") && (forkVal == "" || vis == "") {
			ev.incomplete = true
		}
		candidateEdges := slices.Clone(bySource[id])
		if parent.ID != "" && parent.ID != id {
			for _, edge := range bySource[parent.ID] {
				if edge.EdgeType == "federated_access" {
					candidateEdges = append(candidateEdges, edge)
				}
			}
		}
		for _, edge := range candidateEdges {
			if edge.Properties["condition"] == "disabled" {
				continue
			}
			if ev.fork && (edge.EdgeType != "federated_access" || !slices.Contains(strings.Split(edge.Properties["provenance"], "+"), "trust_policy")) {
				continue
			}
			target := byID[edge.DstID]
			if target.ID == "" {
				ev.incomplete = true
			}
			switch edge.EdgeType {
			case "federated_access":
				if target.Type != "iam_role" && target.Type != "gcp_service_account" {
					continue
				}
				ps, _ := peers.Peers(ctx, target.ID)
				if s.workflowPeers == nil && !privilegedIdentity(target) {
					ev.incomplete = true
				}
				if privilegedIdentity(target) || slices.ContainsFunc(ps, func(p finding.Finding) bool { return p.Type == "ciem_privesc" }) {
					ev.target = true
				}
			case "github_workflow_token":
				if target.Type == "github_app_token_scope" && target.Metadata["condition"] != "disabled" && (writePermission(target.Metadata["effective_permissions"]) || writePermission(edge.Properties["permissions"])) {
					ev.target = true
				}
			}
		}
		pageKeep(ctx, s.safety, "workflow_risk", id, ev)
	}
}

func identityGrantPrivileged(a asset.Asset) bool {
	return a.Metadata["admin"] == "true" || a.Metadata["privilege_tier"] == "admin" || a.Metadata["privilege_tier"] == "can_escalate_to_admin"
}

func privilegedIdentity(a asset.Asset) bool {
	return identityGrantPrivileged(a)
}

// workflowAssets shares successful page asset reads with routing and safety.
func (s *Service) workflowAssets(ctx context.Context, r seedBatchReader, ids []string) ([]asset.Asset, error) {
	var out []asset.Asset
	var missing []string
	for _, id := range ids {
		if a, ok := pageCached[asset.Asset](ctx, s.safety, "get", id); ok && a.ID != "" {
			out = append(out, a)
		} else {
			missing = append(missing, id)
		}
	}
	if len(missing) == 0 {
		return out, nil
	}
	rows, err := r.ByIDs(ctx, missing)
	if err != nil {
		return nil, err
	}
	for _, a := range rows {
		pagePrime(ctx, s.safety, "get", a.ID, a, nil)
	}
	return append(out, rows...), nil
}

func writePermission(raw string) bool {
	var permissions map[string]string
	if json.Unmarshal([]byte(raw), &permissions) != nil {
		return false
	}
	for _, level := range permissions {
		if level == "write" || level == "admin" {
			return true
		}
	}
	return false
}

func workflowRisk(f finding.Finding, ev workflowEvidence) (int, string, string) {
	if !workflowRiskCheck(f.CheckID) {
		return 0, "", ""
	}
	target := ev.target || intrinsicWorkflowTarget(f.CheckID) && ev.nonFork
	if ev.fork && !ev.target {
		if ev.incomplete {
			return 0, "", "workflow target privilege or repository posture could not be read in full"
		}
		return 0, "", ""
	}
	if f.CheckID == "github-workflow-unpinned-action" {
		if ev.target {
			return ThresholdHigh, MustFixElevated, workflowEvidenceReason("unpinned action can access a privileged workflow target", ev)
		}
		if ev.incomplete {
			return 0, "", "workflow target privilege or repository posture could not be read in full"
		}
		return 0, "", ""
	}
	if target {
		if ev.public && ev.nonFork {
			return ThresholdPage, MustFix, workflowEvidenceReason("public non-fork workflow has a privileged credential path", ev)
		}
		if ev.private {
			return ThresholdHigh, MustFixElevated, workflowEvidenceReason("private repository workflow with a privileged credential path", ev)
		}
		return ThresholdHigh, MustFixElevated, workflowEvidenceReason("workflow has a privileged credential path; public non-fork status is not established", ev)
	}
	if ev.incomplete {
		return 0, "", "workflow target privilege or repository posture could not be read in full"
	}
	if ev.nonFork && ev.public {
		return ThresholdHigh, MustFixElevated, "public non-fork workflow accepts untrusted input; no privileged target observed"
	}
	if ev.nonFork && ev.private {
		return ThresholdPipeline, MustFixRoutine, "private non-fork workflow accepts untrusted input; no privileged target observed"
	}
	return 0, "", ""
}

func workflowEvidenceReason(reason string, ev workflowEvidence) string {
	if ev.incomplete {
		return reason + "; target privilege or repository posture could not be read in full"
	}
	return reason
}

func oidcRisk(f finding.Finding, seed asset.Asset) (int, string, string) {
	switch f.CheckID {
	case "aws-iam-github-oidc-unscoped-subject":
		if identityGrantPrivileged(seed) {
			return ThresholdPage, MustFix, "GitHub OIDC trust has an unscoped subject on a privileged role"
		}
		return ThresholdPage, MustFixElevated, "GitHub OIDC trust has an unscoped subject; role privilege is not established"
	case "aws-iam-github-oidc-wildcard-repo":
		if identityGrantPrivileged(seed) {
			return ThresholdHigh, MustFixElevated, "GitHub OIDC trust allows multiple repositories into a privileged role"
		}
	}
	return 0, "", ""
}

func (s *Service) workflowRiskFor(ctx context.Context, f finding.Finding, seed asset.Asset) (int, string, string) {
	if workflowRiskCheck(f.CheckID) {
		ev, ok := pageCached[workflowEvidence](ctx, s.safety, "workflow_risk", f.ResourceID)
		if !ok {
			ev.incomplete = true
		}
		return workflowRisk(f, ev)
	}
	ev, _ := pageCached[workflowEvidence](ctx, s.safety, "workflow_risk", f.ResourceID)
	if ev.target {
		copySeed := seed
		copySeed.Metadata = map[string]string{"admin": "true"}
		return oidcRisk(f, copySeed)
	}
	floor, class, reason := oidcRisk(f, seed)
	if f.CheckID == "aws-iam-github-oidc-unscoped-subject" && class == MustFixElevated && s.blast != nil {
		n, _, err := blastMeasure(ctx, s.blast, f.ResourceID)
		if err == nil && n >= mustFixBlastThreshold {
			return floor, MustFix, "GitHub OIDC trust has an unscoped subject and a measured broad blast radius"
		}
	}
	return floor, class, reason
}

func workflowFactor(floor int, reason string) Factor {
	return Factor{Source: "workflow_risk", Floor: floor, Detail: fmt.Sprintf("floored by workflow or OIDC evidence: %s", reason)}
}

// workflowFingerprint is included in both change-gate and drift reads, so a
// target or repository posture change cannot leave a previously cached score.
func (s *Service) workflowFingerprint(ctx context.Context, f finding.Finding) string {
	if !workflowRiskCheck(f.CheckID) && f.CheckID != "aws-iam-github-oidc-unscoped-subject" && f.CheckID != "aws-iam-github-oidc-wildcard-repo" {
		return ""
	}
	ev, ok := pageCached[workflowEvidence](ctx, s.safety, "workflow_risk", f.ResourceID)
	if !ok {
		return "/workflow:unmeasured"
	}
	return fmt.Sprintf("/workflow:%t:%t:%t:%t:%t:%t", ev.fork, ev.nonFork, ev.public, ev.private, ev.target, ev.incomplete)
}
