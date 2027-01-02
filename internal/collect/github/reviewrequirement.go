package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// reviewRulesPerRepo is how many rules of the default branch one query reads.
// A branch with more has a truncated list, and a truncated list that shows no
// pull-request rule proves nothing.
const reviewRulesPerRepo = 20

// reviewBatchSize is how many repositories one review query asks about. Each
// asks for twenty rules with their rulesets, so a hundred-repository query
// runs past GitHub's GraphQL timeout (a 504, retried twice by doJSON before it
// fails) on a large estate; a quarter of that answers in a few seconds.
const (
	reviewBatchSize = 25
	reviewMinSplit  = 6
)

// reviewPhaseBudget bounds the whole review read. The phase runs beside the
// others and the source scan waits for all of them, so a GraphQL outage must
// not hold the sweep: once it is spent, every repository not yet read stays
// unknown. A variable so tests need not wait it out.
var reviewPhaseBudget = 4 * time.Minute

// collectReviewRequirements reads, for every non-archived repo with a default
// branch, whether that branch requires an approving review by people: the
// classic branch-protection rule and the active repository and organization
// rulesets that apply to the branch (ADR 107).
//
// Every such repo is in the result. One whose rule was not read is
// asset.UnknownReview, never "not required": the gate that decides whether an
// agent may open a code-fix pull request opens only for a rule that was seen.
// It is never carried forward from an earlier sweep either: a stale "required"
// is the one value that would open the gate for a branch that has since lost it.
//
// bp is collectBranchProtection's result. A repo it did not observe is unknown
// here without a query, and so is every repo when it was discarded as a
// permission gap.
//
// The second result is what the same read says about the branch's rules,
// present only for a repo whose rules were observed (see observeBranchRules).
func (c *Collector) collectReviewRequirements(ctx context.Context, baseURL, token string, repos []repo, bp map[string]string) (map[string]asset.ReviewRequirement, map[string]branchRules) {
	out := map[string]asset.ReviewRequirement{}
	rules := map[string]branchRules{}
	var targets []repo
	for _, r := range repos {
		if r.Archived || r.DefaultBranch == "" || !strings.Contains(r.FullName, "/") {
			continue
		}
		out[r.FullName] = asset.UnknownReview()
		if _, observed := bp[r.FullName]; observed {
			targets = append(targets, r)
		}
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, reviewPhaseBudget)
	defer cancel()
	unread := 0
	for start := 0; start < len(targets); start += reviewBatchSize {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && parent.Err() == nil {
			left := len(targets) - start
			unread += left
			log.FromContext(ctx).Warn().Int("unread", left).Int("targets", len(targets)).Dur("budget", reviewPhaseBudget).
				Msg("review-requirement: review budget exhausted; the repositories not yet read are unknown")
			break
		}
		batch := targets[start:min(start+reviewBatchSize, len(targets))]
		unread += c.reviewSplit(ctx, baseURL, token, batch, out, rules)
	}
	if unread > 0 {
		log.FromContext(ctx).Warn().Int("unread", unread).Int("targets", len(targets)).
			Msg("review-requirement: some repos unread; they are unknown, and code fixes there need Vulngraph's approval")
	}
	return out, rules
}

type reviewResponse struct {
	Data   map[string]*reviewRepo `json:"data"`
	Errors []struct {
		Type string `json:"type"`
		Path []any  `json:"path"`
	} `json:"errors"`
}

type reviewRepo struct {
	DefaultBranchRef *struct {
		BranchProtectionRule *reviewClassic `json:"branchProtectionRule"`
		Rules                *struct {
			PageInfo struct {
				HasNextPage bool `json:"hasNextPage"`
			} `json:"pageInfo"`
			Nodes []reviewRule `json:"nodes"`
		} `json:"rules"`
	} `json:"defaultBranchRef"`
}

type reviewClassic struct {
	RequiresApprovingReviews     bool `json:"requiresApprovingReviews"`
	RequiredApprovingReviewCount int  `json:"requiredApprovingReviewCount"`
	RequiresCodeOwnerReviews     bool `json:"requiresCodeOwnerReviews"`
	DismissesStaleReviews        bool `json:"dismissesStaleReviews"`
	RequireLastPushApproval      bool `json:"requireLastPushApproval"`
	IsAdminEnforced              bool `json:"isAdminEnforced"`
	// AllowsForcePushes is nil when the field was not returned.
	AllowsForcePushes *bool `json:"allowsForcePushes"`
	// RequiresStatusChecks is nil when the field was not returned.
	RequiresStatusChecks *bool `json:"requiresStatusChecks"`
	// BypassPullRequestAllowances is nil when the connection was not returned.
	BypassPullRequestAllowances *totalCount `json:"bypassPullRequestAllowances"`
}

type totalCount struct {
	TotalCount int `json:"totalCount"`
}

type reviewParameters struct {
	RequiredApprovingReviewCount int  `json:"requiredApprovingReviewCount"`
	RequireCodeOwnerReview       bool `json:"requireCodeOwnerReview"`
	DismissStaleReviewsOnPush    bool `json:"dismissStaleReviewsOnPush"`
	RequireLastPushApproval      bool `json:"requireLastPushApproval"`
}

// reviewRuleset is the ruleset a rule belongs to.
type reviewRuleset struct {
	Enforcement  string      `json:"enforcement"`
	BypassActors *totalCount `json:"bypassActors"`
}

type reviewRule struct {
	Type              string            `json:"type"`
	Parameters        *reviewParameters `json:"parameters"`
	RepositoryRuleset *reviewRuleset    `json:"repositoryRuleset"`
}

// reviewSplit reads one batch into out and rules and returns how many of its
// repositories stay unknown. A batch GitHub could not serve (a 5xx, sent once
// and not retried as it is, or an error naming no repository) is asked again
// in halves while each half keeps at least reviewMinSplit repositories: a
// 25-repository batch costs at most seven queries (25, then 12 and 13, then
// 6, 6, 6 and 7), and reviewPhaseBudget bounds them all. A rate limit (HTTP
// or GraphQL RATE_LIMITED), a refused credential or a cancelled sweep is not
// split, since a smaller query cannot change that answer.
func (c *Collector) reviewSplit(ctx context.Context, baseURL, token string, batch []repo, out map[string]asset.ReviewRequirement, rules map[string]branchRules) int {
	got, gotRules, err := c.reviewBatch(ctx, baseURL, token, batch)
	if err == nil {
		for name, req := range got {
			out[name] = req
		}
		for name, br := range gotRules {
			rules[name] = br
		}
		return 0
	}
	var ae *apiError
	splittable := (errors.As(err, &ae) && ae.status >= 500) || errors.Is(err, errReviewQueryRejected)
	if !splittable || len(batch) < 2*reviewMinSplit || ctx.Err() != nil {
		log.FromContext(ctx).Debug().Err(err).Int("repos", len(batch)).Msg("review-requirement: batch unread; repos are unknown")
		return len(batch)
	}
	mid := len(batch) / 2
	return c.reviewSplit(ctx, baseURL, token, batch[:mid], out, rules) + c.reviewSplit(ctx, baseURL, token, batch[mid:], out, rules)
}

// errReviewQueryRejected is a review query GitHub refused as a whole.
var errReviewQueryRejected = errors.New("query rejected")

func (c *Collector) reviewBatch(ctx context.Context, baseURL, token string, batch []repo) (map[string]asset.ReviewRequirement, map[string]branchRules, error) {
	var q strings.Builder
	q.WriteString("query {")
	for i, r := range batch {
		owner, name, _ := strings.Cut(r.FullName, "/")
		fmt.Fprintf(&q, " r%d: repository(owner:%q, name:%q){ defaultBranchRef{ "+
			"branchProtectionRule{ requiresApprovingReviews requiredApprovingReviewCount requiresCodeOwnerReviews dismissesStaleReviews requireLastPushApproval isAdminEnforced allowsForcePushes requiresStatusChecks bypassPullRequestAllowances(first:1){ totalCount } } "+
			"rules(first:%d){ pageInfo{ hasNextPage } nodes{ type repositoryRuleset{ enforcement bypassActors(first:1){ totalCount } } "+
			"parameters{ ... on PullRequestParameters{ requiredApprovingReviewCount requireCodeOwnerReview dismissStaleReviewsOnPush requireLastPushApproval } } } } } }",
			i, owner, name, reviewRulesPerRepo)
	}
	q.WriteString(" }")
	body, err := json.Marshal(map[string]string{"query": q.String()})
	if err != nil {
		return nil, nil, fmt.Errorf("reviewBatch: encode: %w", err)
	}
	// A 5xx here is a query GitHub could not serve in time; the same query
	// sent again times out again, so reviewSplit halves it instead.
	req, err := http.NewRequestWithContext(withoutServerRetry(ctx), http.MethodPost, graphQLURL(baseURL), bytes.NewReader(body))
	if err != nil {
		return nil, nil, fmt.Errorf("reviewBatch: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	var out reviewResponse
	if err := c.doJSON(req, http.StatusOK, &out); err != nil {
		return nil, nil, fmt.Errorf("reviewBatch: %w", err)
	}
	failed := map[string]bool{}
	for _, e := range out.Errors {
		if len(e.Path) == 0 && e.Type == "RATE_LIMITED" {
			return nil, nil, fmt.Errorf("reviewBatch: %w", &apiError{status: http.StatusOK, rateLimited: true, message: "RATE_LIMITED"})
		}
		if len(e.Path) == 0 {
			return nil, nil, fmt.Errorf("reviewBatch: %w", errReviewQueryRejected)
		}
		if alias, ok := e.Path[0].(string); ok {
			failed[alias] = true
		}
	}
	if out.Data == nil {
		return nil, nil, fmt.Errorf("reviewBatch: query returned no data")
	}
	got := make(map[string]asset.ReviewRequirement, len(batch))
	gotRules := map[string]branchRules{}
	for i, r := range batch {
		alias := fmt.Sprintf("r%d", i)
		repoData := out.Data[alias]
		if failed[alias] || repoData == nil || repoData.DefaultBranchRef == nil {
			continue // stays unknown
		}
		ref := repoData.DefaultBranchRef
		var rules []reviewRule
		truncated := true
		if ref.Rules != nil {
			rules, truncated = ref.Rules.Nodes, ref.Rules.PageInfo.HasNextPage
		}
		got[r.FullName] = combineReview(ref.BranchProtectionRule, rules, truncated)
		if ref.Rules != nil {
			if br, ok := observeBranchRules(ref.BranchProtectionRule, rules, truncated); ok {
				gotRules[r.FullName] = br
			}
		}
	}
	return got, gotRules, nil
}

// combineReview merges the classic rule and the branch's pull-request rules
// into one requirement. The strictest of each setting wins, as on GitHub.
// Active rules with bypass actors still require review for other actors. A rule list
// that was cut short or never read, and showed no counting rule, leaves the
// answer unknown: the rule that matters may be on the next page.
func combineReview(classic *reviewClassic, rules []reviewRule, truncated bool) asset.ReviewRequirement {
	req := asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewUnknown}
	classicRequires := false
	if classic != nil {
		req.AdminEnforced = asset.ReviewNotRequired
		if classic.IsAdminEnforced {
			req.AdminEnforced = asset.ReviewRequired
		}
		if classic.RequiresApprovingReviews && classic.RequiredApprovingReviewCount >= 1 {
			classicRequires = true
			req.Count = classic.RequiredApprovingReviewCount
			req.CodeOwner = classic.RequiresCodeOwnerReviews
			req.DismissesStale = classic.DismissesStaleReviews
			req.RequireLastPush = classic.RequireLastPushApproval
			if classic.BypassPullRequestAllowances != nil {
				req.BypassCount, req.BypassKnown = classic.BypassPullRequestAllowances.TotalCount, true
			}
		}
	}
	rulesetRequires := false
	zeroBypassRuleset := false
	// When a ruleset binds everyone, only settings from rules that also bind
	// everyone establish the effective protection for bypass actors.
	var binding asset.ReviewRequirement
	if classicRequires && classic.IsAdminEnforced && req.BypassKnown && req.BypassCount == 0 {
		binding = req
	}
	unknownBypass := classicRequires && !req.BypassKnown
	for _, r := range rules {
		if r.Type != "PULL_REQUEST" || r.Parameters == nil || r.RepositoryRuleset == nil || r.RepositoryRuleset.Enforcement != "ACTIVE" {
			continue
		}
		p := r.Parameters
		// A pull-request rule that asks for no approval requires no review, whatever
		// else it sets.
		if p.RequiredApprovingReviewCount >= 1 {
			rulesetRequires = true
			req.Count = max(req.Count, p.RequiredApprovingReviewCount)
			req.CodeOwner = req.CodeOwner || p.RequireCodeOwnerReview
			req.DismissesStale = req.DismissesStale || p.DismissStaleReviewsOnPush
			req.RequireLastPush = req.RequireLastPush || p.RequireLastPushApproval
			bypass := r.RepositoryRuleset.BypassActors
			if bypass == nil {
				unknownBypass = true
			} else if bypass.TotalCount == 0 {
				zeroBypassRuleset = true
				binding.Count = max(binding.Count, p.RequiredApprovingReviewCount)
				binding.CodeOwner = binding.CodeOwner || p.RequireCodeOwnerReview
				binding.DismissesStale = binding.DismissesStale || p.DismissStaleReviewsOnPush
				binding.RequireLastPush = binding.RequireLastPush || p.RequireLastPushApproval
			} else if !req.BypassKnown || bypass.TotalCount > req.BypassCount {
				req.BypassCount, req.BypassKnown = bypass.TotalCount, true
			}
		}
	}
	switch {
	case classicRequires && rulesetRequires:
		req.State, req.Source = asset.ReviewRequired, asset.ReviewSourceBoth
	case classicRequires:
		req.State, req.Source = asset.ReviewRequired, asset.ReviewSourceBranchProtection
	case rulesetRequires:
		req.State, req.Source, req.AdminEnforced = asset.ReviewRequired, asset.ReviewSourceRuleset, asset.ReviewUnknown
	case truncated:
		return asset.UnknownReview()
	}
	if zeroBypassRuleset {
		req.AdminEnforced, req.BypassKnown, req.BypassCount = asset.ReviewRequired, true, 0
		req.Count, req.CodeOwner = binding.Count, binding.CodeOwner
		req.DismissesStale, req.RequireLastPush = binding.DismissesStale, binding.RequireLastPush
	} else {
		if rulesetRequires && req.AdminEnforced != asset.ReviewRequired {
			req.AdminEnforced = asset.ReviewUnknown
		}
		if unknownBypass {
			req.BypassKnown, req.BypassCount = false, 0
		}
	}
	return req
}
