package github

import "github.com/vulngraph/vulngraph/internal/collect/iac"

// addWorkflowLint writes the lint keys of a workflow asset. Only a file read in
// full by this sweep, and parsed by a version that lints, has them: a workflow
// carried over from an earlier snapshot gets lint_coverage=unknown and no
// lint keys, so a check can never read it as clean.
func addWorkflowLint(meta map[string]string, w iac.WorkflowSupplyChain, r repo, fileRead bool) {
	if !fileRead || w.Lint == nil {
		meta["lint_coverage"] = "unknown"
		return
	}
	l := w.Lint
	meta["lint_coverage"] = "complete"
	meta["lint_unpinned_actions"] = jsonString(nonNil(l.UnpinnedActions))
	meta["lint_permissions"] = l.Permissions
	meta["lint_prt_checkout"] = jsonString(nonNil(l.PullRequestTargetCheckout))
	meta["lint_expression_injection"] = jsonString(nonNil(l.ExpressionInjection))
	meta["lint_fork_artifacts"] = jsonString(nonNil(l.ForkArtifacts))
	meta["lint_self_hosted_jobs"] = jsonString(nonNil(l.SelfHostedJobs))
	meta["lint_federated_app_token"] = "false"
	if w.Federated() {
		meta["lint_federated_app_token"] = "true"
	}
	if knownRepoVisibility(r.Visibility) {
		meta["source_visibility"] = r.Visibility
	}
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
