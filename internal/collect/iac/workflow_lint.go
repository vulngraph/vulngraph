package iac

import (
	"regexp"
	"slices"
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
	// full commit SHA or container image digest. Local, same-owner and GitHub-owned
	// (actions/, github/) references are not listed.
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
	// RunnerUnknownJobs are jobs whose runs-on is neither a known GitHub-hosted
	// label nor a self-hosted one: an expression, a runner group or a custom
	// label. Where they run is not known from the file.
	RunnerUnknownJobs []string `json:"runner_unknown_jobs,omitempty"`
}

// WorkflowLintHit locates one lint finding by job and step index; Evidence
// names the action or context, never step content.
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
	if w.Cloud != nil {
		cloud := make([]WorkflowCloud, len(w.Cloud))
		copy(cloud, w.Cloud)
		for i := range cloud {
			cloud[i].CredentialProvided = false
			cloud[i].Step = 0
			cloud[i].UnresolvedTarget = false
		}
		w.Cloud = cloud
	}
	return w
}

// Federated reports whether any token step of the workflow exchanges the run's
// OIDC token for an App installation token. A step that never runs does not.
func (w WorkflowSupplyChain) Federated() bool {
	for _, t := range w.Tokens {
		if t.Federated && t.Condition != "disabled" {
			return true
		}
	}
	return false
}

func lintWorkflow(permissions any, jobs map[string]supplyJob, ids, triggers []string, forkFlag bool, owner string) *WorkflowLint {
	lint := &WorkflowLint{Permissions: LintPermissionsDeclared}
	prTarget, workflowRun := slices.Contains(triggers, "pull_request_target"), slices.Contains(triggers, "workflow_run")
	unpinned := map[string]bool{}
	writeAll, inherits := false, false
	allJobsDeclare := true
	for _, id := range ids {
		job := jobs[id]
		if job.Permissions == "write-all" {
			writeAll = true
		}
		if job.Permissions == nil {
			inherits = true
			if job.Uses == "" {
				allJobsDeclare = false
			}
		}
		if unpinnedThirdParty(job.Uses, owner) {
			unpinned[job.Uses] = true
		}
		if job.Uses != "" && !strings.HasPrefix(job.Uses, "./") {
			// The callee's runners are not visible from this file.
			lint.RunnerUnknownJobs = append(lint.RunnerUnknownJobs, id)
		}
		if job.Uses == "" {
			switch classifyRunner(job.RunsOn) {
			case runnerSelfHosted:
				lint.SelfHostedJobs = append(lint.SelfHostedJobs, id)
			case runnerUnknown:
				lint.RunnerUnknownJobs = append(lint.RunnerUnknownJobs, id)
			}
		}
		checkedOut := false
		for i, step := range job.Steps {
			if unpinnedThirdParty(step.Uses, owner) {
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
			if action, _, _ := strings.Cut(strings.ToLower(step.Uses), "@"); action == "actions/github-script" {
				if context := untrustedExpression(scalarArg(step.With, "script")); context != "" {
					lint.ExpressionInjection = append(lint.ExpressionInjection, WorkflowLintHit{Job: id, Step: i, Evidence: "actions/github-script script: " + context})
				}
			}
			if action := artifactDownload(step); workflowRun && action != "" && !sameRunRepositoryGuard(job.If, step.If) {
				lint.ForkArtifacts = append(lint.ForkArtifacts, WorkflowLintHit{Job: id, Step: i, Evidence: action})
			}
		}
	}
	for ref := range unpinned {
		lint.UnpinnedActions = append(lint.UnpinnedActions, ref)
	}
	sort.Strings(lint.UnpinnedActions)
	writeAll = writeAll || (permissions == "write-all" && inherits)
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
func unpinnedThirdParty(uses string, owners ...string) bool {
	uses = strings.TrimSpace(uses)
	if uses == "" || strings.HasPrefix(uses, "./") {
		return false
	}
	if strings.HasPrefix(uses, "docker://") {
		_, ref, ok := strings.Cut(uses, "@sha256:")
		return !ok || !isHex64(ref)
	}
	name, ref, _ := strings.Cut(uses, "@")
	if owner, _, _ := strings.Cut(strings.ToLower(name), "/"); owner == "actions" || owner == "github" || (len(owners) > 0 && owners[0] != "" && strings.EqualFold(owner, owners[0])) {
		return false
	}
	return !commitSHARE.MatchString(ref)
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// artifactDownload names the action or command of a step that downloads an
// artifact from another run, or "". actions/download-artifact reads another
// run only with run-id; the third-party downloaders default to the run that
// triggered this one.
func artifactDownload(step supplyStep) string {
	action, _, _ := strings.Cut(strings.ToLower(step.Uses), "@")
	switch {
	case action == "actions/download-artifact":
		if scalarArg(step.With, "run-id") != "" {
			return action
		}
	case action == "actions/github-script":
		script := scalarArg(step.With, "script")
		if strings.Contains(script, "listWorkflowRunArtifacts") || strings.Contains(script, "downloadArtifact") {
			return action
		}
	case action != "" && strings.Contains(action[strings.LastIndex(action, "/")+1:], "download-artifact"):
		return action
	}
	for _, command := range strings.FieldsFunc(strings.ReplaceAll(step.Run, "\\\n", " "), func(r rune) bool { return r == '\n' || r == ';' || r == '&' || r == '|' }) {
		if strings.Contains(strings.Join(strings.Fields(command), " "), "gh run download") {
			return "run: gh run download"
		}
	}
	return ""
}

const workflowRunRepositoryTerm = "github.event.workflow_run.head_repository.full_name==github.repository"

// sameRunRepositoryGuard reports a conjunct of a job or step condition that
// limits a workflow_run workflow to runs of its own repository, so that a
// fork's run never reaches the step.
func sameRunRepositoryGuard(conditions ...string) bool {
	for _, condition := range conditions {
		expr := strings.TrimSpace(condition)
		if strings.HasPrefix(expr, "${{") && strings.HasSuffix(expr, "}}") {
			expr = expr[3 : len(expr)-2]
		}
		if strings.Contains(expr, "${{") || strings.Contains(expr, "}}") {
			continue
		}
		if runGuardConjunct(expr, 0) {
			return true
		}
	}
	return false
}

func runGuardConjunct(expr string, depth int) bool {
	parts, ok := splitConjuncts(expr)
	if !ok || depth > guardMaxDepth {
		return false
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if inner, wrapped := unwrapParens(part); wrapped {
			if runGuardConjunct(inner, depth+1) {
				return true
			}
			continue
		}
		term := strings.ToLower(strings.Join(strings.Fields(part), ""))
		if term == workflowRunRepositoryTerm || term == "github.repository==github.event.workflow_run.head_repository.full_name" {
			return true
		}
	}
	return false
}

// githubHostedRE is the exact set of standard GitHub-hosted runner labels.
// Larger runners are named by the organization, so they cannot be told from a
// custom label and stay unknown.
var githubHostedRE = regexp.MustCompile(`^(ubuntu-(latest|\d{2}\.04(-arm)?)|ubuntu-slim|windows-(latest|20(19|22|25))|windows-11-arm|macos-(latest|\d{2})(-(large|xlarge))?|macos-(13|15)-intel)$`)

type runnerKind int

const (
	runnerHosted runnerKind = iota
	runnerSelfHosted
	runnerUnknown
)

// classifyRunner answers where a job runs. Only the standard GitHub-hosted
// labels are hosted; a self-hosted label is self-hosted; an
// expression, a runner group, a custom label or a missing runs-on is unknown,
// because any of them can route to a self-hosted runner.
func classifyRunner(runsOn any) runnerKind {
	var labels []string
	grouped, mapped := false, false
	switch v := runsOn.(type) {
	case string:
		labels = []string{v}
	case []any:
		for _, l := range v {
			s, ok := l.(string)
			if !ok {
				return runnerUnknown
			}
			labels = append(labels, s)
		}
	case map[string]any:
		grouped, mapped = v["group"] != nil, true
		switch l := v["labels"].(type) {
		case nil:
		case string:
			labels = []string{l}
		case []any:
			for _, e := range l {
				s, ok := e.(string)
				if !ok {
					return runnerUnknown
				}
				labels = append(labels, s)
			}
		default:
			return runnerUnknown
		}
	default:
		return runnerUnknown
	}
	for _, l := range labels {
		if strings.Contains(strings.ToLower(l), "self-hosted") {
			return runnerSelfHosted
		}
	}
	if grouped || mapped || len(labels) == 0 {
		return runnerUnknown
	}
	for _, l := range labels {
		l = strings.ToLower(strings.TrimSpace(l))
		if !githubHostedRE.MatchString(l) {
			return runnerUnknown
		}
	}
	return runnerHosted
}
