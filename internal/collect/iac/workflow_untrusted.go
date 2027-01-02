package iac

import (
	"regexp"
	"strconv"
	"strings"
)

// WorkflowUntrusted names the first step of a job that executes input a pull
// request author controls. It holds step indexes and context names, never the
// content of a step.
type WorkflowUntrusted struct {
	Step     int    `json:"step"`
	Reason   string `json:"reason"` // script_injection, run_after_checkout, local_action_after_checkout
	Evidence string `json:"evidence"`
}

// Triggers that run from the default branch with secrets and a write-capable
// token, and that someone without write access can cause. pull_request and its
// review events are absent on purpose: from a fork they run with no secrets
// and a read-only token.
var publicInputTriggerSet = map[string]bool{
	"pull_request_target": true,
	"issue_comment":       true,
	"issues":              true,
	"discussion":          true,
	"discussion_comment":  true,
	"workflow_run":        true,
}

func publicInputTriggers(triggers []string) []string {
	var out []string
	for _, trigger := range triggers {
		if publicInputTriggerSet[trigger] {
			out = append(out, trigger)
		}
	}
	return out
}

// forkFlagGuards reports whether a head.repo.fork test restricts the workflow
// to same-repository pull requests. On every event but a pull request,
// github.event.pull_request is null and `null == false` is true in an Actions
// expression, so the test passes instead of restricting.
func forkFlagGuards(publicTriggers []string) bool {
	for _, trigger := range publicTriggers {
		if trigger != "pull_request_target" {
			return false
		}
	}
	return len(publicTriggers) > 0
}

type repositoryGuard int

const (
	guardNone repositoryGuard = iota
	guardFullName
	guardForkFlag
)

const (
	headRepoContext = "github.event.pull_request.head.repo."
	// guardMaxDepth bounds the parenthesis nesting followed. Deeper nesting is
	// not a guard, which keeps a hostile file from costing quadratic time.
	guardMaxDepth = 8
)

// sameRepositoryGuard reports the same-repository test that is a conjunct of
// expr, so that expr can only be true for a pull request from the repository
// itself. A test under `||`, or in an expression this cannot split into
// conjuncts, is not a guard.
func sameRepositoryGuard(expr string) repositoryGuard {
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "${{") && strings.HasSuffix(expr, "}}") {
		expr = expr[3 : len(expr)-2]
	}
	if strings.Contains(expr, "${{") || strings.Contains(expr, "}}") {
		return guardNone
	}
	return conjunctGuard(expr, 0)
}

func conjunctGuard(expr string, depth int) repositoryGuard {
	parts, ok := splitConjuncts(expr)
	if !ok || depth > guardMaxDepth {
		return guardNone
	}
	found := guardNone
	for _, part := range parts {
		part = strings.TrimSpace(part)
		guard := guardTerm(part)
		if inner, wrapped := unwrapParens(part); wrapped {
			guard = conjunctGuard(inner, depth+1)
		}
		if guard == guardFullName {
			return guard
		}
		if guard != guardNone {
			found = guard
		}
	}
	return found
}

// splitConjuncts splits expr at its top-level `&&`. It reports false for a
// top-level `||`, unbalanced parentheses or an unterminated string.
func splitConjuncts(expr string) ([]string, bool) {
	var parts []string
	depth, start, quoted := 0, 0, false
	for i := 0; i < len(expr); i++ {
		switch c := expr[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth < 0 {
				return nil, false
			}
		case depth == 0 && strings.HasPrefix(expr[i:], "||"):
			return nil, false
		case depth == 0 && strings.HasPrefix(expr[i:], "&&"):
			parts = append(parts, expr[start:i])
			start = i + 2
			i++
		}
	}
	if depth != 0 || quoted {
		return nil, false
	}
	return append(parts, expr[start:]), true
}

// unwrapParens returns the inside of s when one pair of parentheses encloses
// all of it.
func unwrapParens(s string) (string, bool) {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return "", false
	}
	depth, quoted := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 && i != len(s)-1 {
				return "", false
			}
		}
	}
	return s[1 : len(s)-1], true
}

func guardTerm(term string) repositoryGuard {
	switch strings.ToLower(strings.Join(strings.Fields(term), "")) {
	case headRepoContext + "full_name==github.repository", "github.repository==" + headRepoContext + "full_name":
		return guardFullName
	case headRepoContext + "fork==false", "false==" + headRepoContext + "fork", "!" + headRepoContext + "fork":
		return guardForkFlag
	}
	return guardNone
}

// stepCondition is executionCondition with one more answer: same_repository,
// when a same-repository guard is a conjunct of the job or step condition.
func stepCondition(forkFlag bool, conditions ...string) string {
	result := executionCondition(conditions...)
	if result != "conditional" {
		return result
	}
	for _, condition := range conditions {
		switch sameRepositoryGuard(condition) {
		case guardFullName:
			return "same_repository"
		case guardForkFlag:
			if forkFlag {
				return "same_repository"
			}
		}
	}
	return result
}

var (
	checkoutRefMarkers        = []string{"github.event.pull_request.head.", "github.head_ref", "refs/pull/", "github.event.workflow_run.head_sha", "github.event.workflow_run.head_branch", "github.event.pull_request.merge_commit_sha"}
	checkoutRepositoryMarkers = []string{headRepoContext, "github.event.workflow_run.head_repository."}
	gitCheckoutMarkers        = []string{"github.event.pull_request.head.", "github.head_ref", "github.event.pull_request.merge_commit_sha"}
)

func firstMarker(s string, markers []string) string {
	for _, marker := range markers {
		if strings.Contains(s, marker) {
			return marker
		}
	}
	return ""
}

// untrustedCheckout says how a step puts pull-request-controlled code in the
// workspace, or "" when it does not. A checkout with no ref is the base.
func untrustedCheckout(step supplyStep) string {
	if action, _, _ := strings.Cut(strings.ToLower(step.Uses), "@"); action == "actions/checkout" {
		if marker := firstMarker(bracketIndexRE.ReplaceAllString(scalarArg(step.With, "ref"), ".$1"), checkoutRefMarkers); marker != "" {
			return "actions/checkout ref: " + marker
		}
		if marker := firstMarker(bracketIndexRE.ReplaceAllString(scalarArg(step.With, "repository"), ".$1"), checkoutRepositoryMarkers); marker != "" {
			return "actions/checkout repository: " + marker
		}
		return ""
	}
	script := strings.ReplaceAll(step.Run, "\\\n", " ")
	for _, command := range strings.FieldsFunc(script, func(r rune) bool { return r == '\n' || r == ';' || r == '&' || r == '|' }) {
		command = bracketIndexRE.ReplaceAllString(strings.Join(strings.Fields(command), " "), ".$1")
		switch {
		case strings.Contains(command, "gh pr checkout"):
			return "run: gh pr checkout"
		case strings.Contains(command, "git fetch") && strings.Contains(command, "pull/"):
			return "run: git fetch pull/"
		case strings.Contains(command, "git fetch") && firstMarker(command, gitCheckoutMarkers) != "":
			return "run: git fetch " + firstMarker(command, gitCheckoutMarkers)
		case strings.Contains(command, "git checkout") && firstMarker(command, gitCheckoutMarkers) != "":
			return "run: git checkout " + firstMarker(command, gitCheckoutMarkers)
		}
	}
	return ""
}

var expressionRE = regexp.MustCompile(`(?s)\$\{\{(.*?)\}\}`)

// bracketIndexRE matches `['name']` and `["name"]` property access, which
// reads the same context as `.name`.
var bracketIndexRE = regexp.MustCompile(`(?i)\[\s*['"]([a-z0-9_-]+)['"]\s*\]`)

var untrustedContexts = []string{
	"github.event.issue.title", "github.event.issue.body",
	"github.event.pull_request.title", "github.event.pull_request.body",
	"github.event.comment.body", "github.event.review.body", "github.event.review_comment.body",
	"github.event.discussion.title", "github.event.discussion.body",
	"github.event.pull_request.head.ref", "github.event.pull_request.head.label",
	"github.event.pull_request.head.repo.default_branch", "github.head_ref",
	"github.event.head_commit.message", "github.event.head_commit.author.name", "github.event.head_commit.author.email",
	"github.event.workflow_run.head_branch", "github.event.workflow_run.head_commit.message",
	"github.event.workflow_run.display_title", "github.event.workflow_run.head_commit.author.",
}

// untrustedExpression returns the attacker-controlled context that a `${{ }}`
// expression in s interpolates, or "".
func untrustedExpression(s string) string {
	for _, m := range expressionRE.FindAllStringSubmatch(s, -1) {
		body := bracketIndexRE.ReplaceAllString(strings.ToLower(m[1]), ".$1")
		if context := firstMarker(body, untrustedContexts); context != "" {
			return context
		}
		if _, rest, ok := strings.Cut(body, "github.event.commits"); ok && (strings.Contains(rest, ".message") || strings.Contains(rest, ".author.")) {
			return "github.event.commits"
		}
		if _, rest, ok := strings.Cut(body, "github.event.workflow_run.pull_requests"); ok && (strings.Contains(rest, ".head.ref") || strings.Contains(rest, ".head.label")) {
			return "github.event.workflow_run.pull_requests"
		}
		if _, rest, ok := strings.Cut(body, "github.event.pages"); ok && strings.Contains(rest, ".page_name") {
			return "github.event.pages"
		}
	}
	return ""
}

// untrustedJob finds the first step that runs pull-request-controlled input for
// someone without write access. Steps that are disabled or sit behind a
// same-repository guard never run for such a person, so they neither check out
// nor execute. Run steps, local actions and known code-executing actions count
// after an untrusted checkout; fetching the code does not execute it itself.
func untrustedJob(job supplyJob, forkFlag bool) *WorkflowUntrusted {
	checkout := ""
	for i, step := range job.Steps {
		if condition := stepCondition(forkFlag, job.If, step.If); condition == "disabled" || condition == "same_repository" {
			continue
		}
		action, _, _ := strings.Cut(strings.ToLower(step.Uses), "@")
		switch {
		case step.Run != "" && checkout != "":
			return &WorkflowUntrusted{Step: i, Reason: "run_after_checkout", Evidence: checkout}
		case checkout != "" && executesCheckoutAction(action, step):
			return &WorkflowUntrusted{Step: i, Reason: "action_after_checkout", Evidence: checkout}
		case strings.HasPrefix(step.Uses, "./") && checkout != "":
			return &WorkflowUntrusted{Step: i, Reason: "local_action_after_checkout", Evidence: checkout}
		case untrustedExpression(step.Run) != "":
			return &WorkflowUntrusted{Step: i, Reason: "script_injection", Evidence: "run: " + untrustedExpression(step.Run)}
		case action == "actions/github-script" && untrustedExpression(scalarArg(step.With, "script")) != "":
			return &WorkflowUntrusted{Step: i, Reason: "script_injection", Evidence: "actions/github-script script: " + untrustedExpression(scalarArg(step.With, "script"))}
		}
		if checkout == "" {
			if evidence := untrustedCheckout(step); evidence != "" {
				checkout = "step " + strconv.Itoa(i) + " " + evidence
			}
		}
	}
	return nil
}

func executesCheckoutAction(action string, step supplyStep) bool {
	switch action {
	case "docker/build-push-action", "golangci/golangci-lint-action", "github/codeql-action/autobuild":
		return true
	case "actions/setup-node":
		return scalarArg(step.With, "cache") != ""
	}
	return (strings.HasPrefix(action, "reviewdog/") && action != "reviewdog/action-setup") || strings.HasPrefix(action, "super-linter/")
}
