package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// reviewRulesPerRepo is how many rules of the default branch one query reads.
// A branch with more has a truncated list, and a truncated list that shows no
// pull-request rule proves nothing.
const reviewRulesPerRepo = 20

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
func (c *Collector) collectReviewRequirements(ctx context.Context, baseURL, token string, repos []repo, bp map[string]string) map[string]asset.ReviewRequirement {
	out := map[string]asset.ReviewRequirement{}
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
	unread := 0
	for start := 0; start < len(targets); start += bpBatchSize {
		batch := targets[start:min(start+bpBatchSize, len(targets))]
		got, err := c.reviewBatch(ctx, baseURL, token, batch)
		if err != nil {
			unread += len(batch)
			log.FromContext(ctx).Debug().Err(err).Int("repos", len(batch)).Msg("review-requirement: batch unread; repos are unknown")
			continue
		}
		for name, req := range got {
			out[name] = req
		}
	}
	if unread > 0 {
		log.FromContext(ctx).Warn().Int("unread", unread).Int("targets", len(targets)).
			Msg("review-requirement: some repos unread; they are unknown, and code fixes there need Vulngraph's approval")
	}
	return out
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
	IsAdminEnforced              bool `json:"isAdminEnforced"`
}

type reviewRule struct {
	Type       string `json:"type"`
	Parameters *struct {
		RequiredApprovingReviewCount int  `json:"requiredApprovingReviewCount"`
		RequireCodeOwnerReview       bool `json:"requireCodeOwnerReview"`
		DismissStaleReviewsOnPush    bool `json:"dismissStaleReviewsOnPush"`
	} `json:"parameters"`
}

func (c *Collector) reviewBatch(ctx context.Context, baseURL, token string, batch []repo) (map[string]asset.ReviewRequirement, error) {
	var q strings.Builder
	q.WriteString("query {")
	for i, r := range batch {
		owner, name, _ := strings.Cut(r.FullName, "/")
		fmt.Fprintf(&q, " r%d: repository(owner:%q, name:%q){ defaultBranchRef{ "+
			"branchProtectionRule{ requiresApprovingReviews requiredApprovingReviewCount requiresCodeOwnerReviews dismissesStaleReviews isAdminEnforced } "+
			"rules(first:%d){ pageInfo{ hasNextPage } nodes{ type parameters{ ... on PullRequestParameters{ requiredApprovingReviewCount requireCodeOwnerReview dismissStaleReviewsOnPush } } } } } }",
			i, owner, name, reviewRulesPerRepo)
	}
	q.WriteString(" }")
	body, err := json.Marshal(map[string]string{"query": q.String()})
	if err != nil {
		return nil, fmt.Errorf("reviewBatch: encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, graphQLURL(baseURL), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("reviewBatch: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	var out reviewResponse
	if err := c.doJSON(req, http.StatusOK, &out); err != nil {
		return nil, fmt.Errorf("reviewBatch: %w", err)
	}
	failed := map[string]bool{}
	for _, e := range out.Errors {
		if len(e.Path) == 0 {
			return nil, fmt.Errorf("reviewBatch: query rejected")
		}
		if alias, ok := e.Path[0].(string); ok {
			failed[alias] = true
		}
	}
	if out.Data == nil {
		return nil, fmt.Errorf("reviewBatch: query returned no data")
	}
	got := make(map[string]asset.ReviewRequirement, len(batch))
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
	}
	return got, nil
}

// combineReview merges the classic rule and the branch's pull-request rules
// into one requirement. The strictest of each setting wins, as on GitHub. A
// rule list that was cut short or never read, and showed no pull-request rule,
// leaves the answer unknown: the rule that matters may be on the next page.
func combineReview(classic *reviewClassic, rules []reviewRule, truncated bool) asset.ReviewRequirement {
	req := asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewUnknown}
	classicRequires := false
	if classic != nil {
		req.AdminEnforced = asset.ReviewNotRequired
		if classic.IsAdminEnforced {
			req.AdminEnforced = asset.ReviewRequired
		}
		req.DismissesStale = classic.DismissesStaleReviews
		if classic.RequiresApprovingReviews && classic.RequiredApprovingReviewCount >= 1 {
			classicRequires = true
			req.Count = classic.RequiredApprovingReviewCount
			req.CodeOwner = classic.RequiresCodeOwnerReviews
		}
	}
	rulesetRequires := false
	for _, r := range rules {
		if r.Type != "PULL_REQUEST" || r.Parameters == nil {
			continue
		}
		p := r.Parameters
		req.DismissesStale = req.DismissesStale || p.DismissStaleReviewsOnPush
		// A pull-request rule that asks for no approval requires no review, whatever
		// else it sets.
		if p.RequiredApprovingReviewCount >= 1 {
			rulesetRequires = true
			req.Count = max(req.Count, p.RequiredApprovingReviewCount)
			req.CodeOwner = req.CodeOwner || p.RequireCodeOwnerReview
		}
	}
	switch {
	case classicRequires && rulesetRequires:
		req.State, req.Source = asset.ReviewRequired, asset.ReviewSourceBoth
	case classicRequires:
		req.State, req.Source = asset.ReviewRequired, asset.ReviewSourceBranchProtection
	case rulesetRequires:
		req.State, req.Source = asset.ReviewRequired, asset.ReviewSourceRuleset
	case truncated:
		return asset.UnknownReview()
	}
	return req
}
