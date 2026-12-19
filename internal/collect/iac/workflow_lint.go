package iac

import (
	"regexp"
	"sort"
	"strings"
)

// Permissions values of WorkflowLint.
const (
	LintPermissionsDeclared = "declared"
	LintPermissionsMissing  = "missing"
	LintPermissionsWriteAll = "write_all"
)

// WorkflowLint is what a workflow file says about its own hygiene. It holds
// action names, job ids, step indexes and context names, never step content.
type WorkflowLint struct {
	// UnpinnedActions are third-party `uses:` references whose ref is not a
	// full commit SHA. Local, docker:// and GitHub-owned (actions/, github/)
	// references are not listed.
	UnpinnedActions []string `json:"unpinned_actions,omitempty"`
	// Permissions is declared when the workflow, or every job, sets a
	// permissions block; write_all when any block is `write-all`.
	Permissions string `json:"permissions"`
	// PullRequestTargetCheckout lists jobs of a pull_request_target workflow
	// that put pull-request code in the workspace.
	PullRequestTargetCheckout []WorkflowLintHit `json:"pull_request_target_checkout,omitempty"`
	// ExpressionInjection lists run steps that interpolate a context an
	// outsider controls.
	ExpressionInjection []WorkflowLintHit `json:"expression_injection,omitempty"`
	// ForkArtifacts lists steps of a workflow_run workflow that download an
	// artifact of the triggering run, which a fork pull request can produce.
	ForkArtifacts []WorkflowLintHit `json:"fork_artifacts,omitempty"`
	// SelfHostedJobs are jobs whose runs-on names a self-hosted runner.
	SelfHostedJobs []string `json:"self_hosted_jobs,omitempty"`
}

type WorkflowLintHit struct {
	Job      string `json:"job"`
	Step     int    `json:"step"`
	Evidence string `json:"evidence"`
}

var commitSHARE = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// Declarations is the workflow as it was before lint and the federated flag
// existed. The workflow asset ID is a digest of this form, so adding lint does
// not retire and recreate every workflow asset.
func (w WorkflowSupplyChain) Declarations() WorkflowSupplyChain {
	w.Lint = nil
	if w.Tokens != nil {
		tokens := make([]WorkflowToken, len(w.Tokens))
		copy(tokens, w.Tokens)
		for i := range tokens {
			tokens[i].Federated = false
		}
		w.Tokens = tokens
	}
	return w
}

// Federated reports whether any token step of the workflow exchanges the run's
// OIDC token for an App installation token.
func (w WorkflowSupplyChain) Federated() bool {
	for _, t := range w.Tokens {
		if t.Federated {
			return true
		}
	}
	return false
}

func lintWorkflow(permissions any, jobs map[string]supplyJob, ids, triggers []string, forkFlag bool) *WorkflowLint {
	lint := &WorkflowLint{Permissions: LintPermissionsDeclared}
	hasTrigger := func(name string) bool {
		for _, t := range triggers {
			if t == name {
				return true
			}
		}
		return false
	}
	prTarget, workflowRun := hasTrigger("pull_request_target"), hasTrigger("workflow_run")
	unpinned := map[string]bool{}
	writeAll := permissions == "write-all"
	allJobsDeclare := true
	for _, id := range ids {
		job := jobs[id]
		if job.Permissions == "write-all" {
			writeAll = true
		}
		if job.Permissions == nil {
			allJobsDeclare = false
		}
		if unpinnedThirdParty(job.Uses) {
			unpinned[job.Uses] = true
		}
		if selfHosted(job.RunsOn) {
			lint.SelfHostedJobs = append(lint.SelfHostedJobs, id)
		}
		checkedOut := false
		for i, step := range job.Steps {
			if unpinnedThirdParty(step.Uses) {
				unpinned[step.Uses] = true
			}
			if condition := stepCondition(forkFlag, job.If, step.If); condition == "disabled" || condition == "same_repository" {
				continue
			}
			if prTarget && !checkedOut {
				if evidence := untrustedCheckout(step); evidence != "" {
					checkedOut = true
					lint.PullRequestTargetCheckout = append(lint.PullRequestTargetCheckout, WorkflowLintHit{Job: id, Step: i, Evidence: evidence})
				}
			}
			if context := untrustedExpression(step.Run); context != "" {
				lint.ExpressionInjection = append(lint.ExpressionInjection, WorkflowLintHit{Job: id, Step: i, Evidence: "run: " + context})
			}
			if action := artifactDownload(step); workflowRun && action != "" {
				lint.ForkArtifacts = append(lint.ForkArtifacts, WorkflowLintHit{Job: id, Step: i, Evidence: action})
			}
		}
	}
	for ref := range unpinned {
		lint.UnpinnedActions = append(lint.UnpinnedActions, ref)
	}
	sort.Strings(lint.UnpinnedActions)
	switch {
	case writeAll:
		lint.Permissions = LintPermissionsWriteAll
	case permissions == nil && (!allJobsDeclare || len(ids) == 0):
		lint.Permissions = LintPermissionsMissing
	}
	return lint
}

// unpinnedThirdParty is true for a remote reference outside GitHub's own
// organizations whose ref is not a full commit SHA. A tag or branch can be
// moved by whoever controls the action's repository.
func unpinnedThirdParty(uses string) bool {
	uses = strings.TrimSpace(uses)
	if uses == "" || strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "docker://") {
		return false
	}
	name, ref, _ := strings.Cut(uses, "@")
	if owner, _, _ := strings.Cut(strings.ToLower(name), "/"); owner == "actions" || owner == "github" {
		return false
	}
	return !commitSHARE.MatchString(ref)
}

// artifactDownload names the action of a step that downloads an artifact from
// another run, or "". actions/download-artifact reads another run only with
// run-id; the third-party downloaders default to the run that triggered this
// one.
func artifactDownload(step supplyStep) string {
	action, _, _ := strings.Cut(strings.ToLower(step.Uses), "@")
	switch {
	case action == "actions/download-artifact":
		if scalarArg(step.With, "run-id") != "" {
			return action
		}
	case strings.Contains(action[strings.LastIndex(action, "/")+1:], "download-artifact"):
		return action
	}
	return ""
}

func selfHosted(runsOn any) bool {
	var labels []string
	switch v := runsOn.(type) {
	case string:
		labels = []string{v}
	case []any:
		for _, l := range v {
			if s, ok := l.(string); ok {
				labels = append(labels, s)
			}
		}
	case map[string]any:
		switch l := v["labels"].(type) {
		case string:
			labels = []string{l}
		case []any:
			for _, e := range l {
				if s, ok := e.(string); ok {
					labels = append(labels, s)
				}
			}
		}
	}
	for _, l := range labels {
		if strings.Contains(strings.ToLower(l), "self-hosted") {
			return true
		}
	}
	return false
}
