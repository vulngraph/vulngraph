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
	meta["lint_runner_unknown_jobs"] = jsonString(nonNil(l.RunnerUnknownJobs))
	// Jobs whose runner is an expression, a group or a custom label may be
	// self-hosted: with none known to be, the answer is unknown, so the key is
	// omitted rather than written as an empty clean set.
	if len(l.SelfHostedJobs) > 0 || len(l.RunnerUnknownJobs) == 0 {
		meta["lint_self_hosted_jobs"] = jsonString(nonNil(l.SelfHostedJobs))
	}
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
