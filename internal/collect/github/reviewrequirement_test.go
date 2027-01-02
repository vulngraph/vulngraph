package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/codefix"
)

func pullRequestRule(count int, codeowner bool) reviewRule {
	return reviewRule{
		Type:              "PULL_REQUEST",
		Parameters:        &reviewParameters{RequiredApprovingReviewCount: count, RequireCodeOwnerReview: codeowner},
		RepositoryRuleset: &reviewRuleset{Enforcement: "ACTIVE", BypassActors: &totalCount{}},
	}
}

func withRuleset(r reviewRule, enforcement string, bypass *totalCount) reviewRule {
	r.RepositoryRuleset = &reviewRuleset{Enforcement: enforcement, BypassActors: bypass}
	return r
}

func TestCombineReview(t *testing.T) {
	zero := &totalCount{}
	for _, tc := range []struct {
		name      string
		classic   *reviewClassic
		rules     []reviewRule
		truncated bool
		want      asset.ReviewRequirement
	}{
		{
			name: "classic rule with two reviews and code owners",
			classic: &reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 2, RequiresCodeOwnerReviews: true, IsAdminEnforced: true,
				DismissesStaleReviews: true, RequireLastPushApproval: true, BypassPullRequestAllowances: zero},
			want: asset.ReviewRequirement{State: asset.ReviewRequired, Count: 2, CodeOwner: true, Source: asset.ReviewSourceBranchProtection,
				AdminEnforced: asset.ReviewRequired, DismissesStale: true, RequireLastPush: true, BypassKnown: true},
		},
		{
			name:    "classic rule with a bypass allowance",
			classic: &reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 1, IsAdminEnforced: true, BypassPullRequestAllowances: &totalCount{TotalCount: 2}},
			want: asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceBranchProtection,
				AdminEnforced: asset.ReviewRequired, BypassCount: 2, BypassKnown: true},
		},
		{
			name:    "classic rule whose bypass list was not returned is not an empty one",
			classic: &reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 1, IsAdminEnforced: true},
			want:    asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceBranchProtection, AdminEnforced: asset.ReviewRequired},
		},
		{
			name:    "classic rule that asks for no review",
			classic: &reviewClassic{RequiresApprovingReviews: false, RequiredApprovingReviewCount: 2, DismissesStaleReviews: true},
			want:    asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewNotRequired},
		},
		{
			name:    "classic rule that requires reviews but a count of zero",
			classic: &reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 0},
			want:    asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewNotRequired},
		},
		{
			name: "active ruleset with no bypass actor binds administrators",
			rules: []reviewRule{func() reviewRule {
				r := pullRequestRule(1, true)
				r.Parameters.RequireLastPushApproval = true
				return r
			}()},
			want: asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, CodeOwner: true, Source: asset.ReviewSourceRuleset,
				AdminEnforced: asset.ReviewRequired, RequireLastPush: true, BypassKnown: true},
		},
		{
			name:  "ruleset that is only evaluating counts for nothing",
			rules: []reviewRule{withRuleset(pullRequestRule(1, false), "EVALUATE", zero)},
			want:  asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewUnknown},
		},
		{
			name:  "disabled ruleset counts for nothing",
			rules: []reviewRule{withRuleset(pullRequestRule(1, false), "DISABLED", zero)},
			want:  asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewUnknown},
		},
		{
			name:  "ruleset with a bypass actor still requires review",
			rules: []reviewRule{withRuleset(pullRequestRule(1, false), "ACTIVE", &totalCount{TotalCount: 1})},
			want:  asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceRuleset, AdminEnforced: asset.ReviewUnknown, BypassKnown: true, BypassCount: 1},
		},
		{
			name:  "ruleset whose bypass list was not returned is still a review rule",
			rules: []reviewRule{withRuleset(pullRequestRule(1, false), "ACTIVE", nil)},
			want:  asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceRuleset, AdminEnforced: asset.ReviewUnknown},
		},
		{
			name:  "rule with no ruleset behind it counts for nothing",
			rules: []reviewRule{{Type: "PULL_REQUEST", Parameters: &reviewParameters{RequiredApprovingReviewCount: 1}}},
			want:  asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewUnknown},
		},
		{
			name:    "both: a zero-bypass ruleset binds administrators",
			classic: &reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 1, BypassPullRequestAllowances: zero},
			rules:   []reviewRule{pullRequestRule(3, true), pullRequestRule(2, false), withRuleset(pullRequestRule(9, true), "EVALUATE", zero)},
			want: asset.ReviewRequirement{State: asset.ReviewRequired, Count: 3, CodeOwner: true, Source: asset.ReviewSourceBoth,
				AdminEnforced: asset.ReviewRequired, BypassKnown: true},
		},
		{
			name:  "a ruleset rule that asks for zero approvals requires nothing",
			rules: []reviewRule{pullRequestRule(0, true)},
			want:  asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewUnknown},
		},
		{
			name:  "other rule types are ignored",
			rules: []reviewRule{{Type: "REQUIRED_STATUS_CHECKS"}},
			want:  asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewUnknown},
		},
		{
			name:  "nothing on a readable branch is not required",
			want:  asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewUnknown},
			rules: []reviewRule{},
		},
		{
			name:      "a cut-short rule list that shows no review rule is unknown",
			truncated: true,
			want:      asset.UnknownReview(),
		},
		{
			name:      "a cut-short list does not unseat a review rule that was seen",
			truncated: true,
			rules:     []reviewRule{pullRequestRule(1, false)},
			want: asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceRuleset, AdminEnforced: asset.ReviewRequired,
				BypassKnown: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, combineReview(tc.classic, tc.rules, tc.truncated))
		})
	}
}

func TestCombineReview_DecideGate(t *testing.T) {
	withBypass := withRuleset(pullRequestRule(1, true), "ACTIVE", &totalCount{TotalCount: 1})
	withBypass.Parameters.DismissStaleReviewsOnPush = true
	r := combineReview(nil, []reviewRule{withBypass}, false)
	require.Equal(t, asset.ReviewRequired, r.State)
	require.True(t, r.BypassKnown)
	require.Equal(t, 1, r.BypassCount)
	require.True(t, r.CodeOwner)
	g := codefix.DecideGate(r, asset.CodeownersMatched)
	require.Equal(t, codefix.GatePRReview, g.Kind)
	require.Contains(t, g.Warnings[0], "1 bypass actor")

	noBypass := pullRequestRule(1, true)
	noBypass.Parameters.DismissStaleReviewsOnPush = true
	r = combineReview(&reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 1, BypassPullRequestAllowances: &totalCount{TotalCount: 2}}, []reviewRule{noBypass}, false)
	g = codefix.DecideGate(r, asset.CodeownersMatched)
	require.Equal(t, codefix.GatePRReview, g.Kind)
	require.Equal(t, asset.ReviewRequired, r.AdminEnforced)
	require.True(t, r.BypassKnown)
	require.Zero(t, r.BypassCount)
	require.Empty(t, g.Warnings)

	// Settings found only on the bypassable classic rule do not bind actors
	// who can bypass it, even though the ruleset itself binds everyone.
	noBypass.Parameters.DismissStaleReviewsOnPush = false
	noBypass.Parameters.RequireCodeOwnerReview = false
	r = combineReview(&reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 2, RequiresCodeOwnerReviews: true, DismissesStaleReviews: true, BypassPullRequestAllowances: &totalCount{TotalCount: 1}}, []reviewRule{noBypass}, false)
	require.Equal(t, 1, r.Count)
	require.False(t, r.DismissesStale)
	require.False(t, r.CodeOwner)
	require.Equal(t, codefix.GateVulngraphApproval, codefix.DecideGate(r, asset.CodeownersMatched).Kind)
	noBypass.Parameters.DismissStaleReviewsOnPush = true
	r = combineReview(&reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 1, RequiresCodeOwnerReviews: true, BypassPullRequestAllowances: &totalCount{}}, []reviewRule{noBypass}, false)
	require.Equal(t, codefix.GateVulngraphApproval, codefix.DecideGate(r, asset.CodeownersMatched).Kind)
	noBypass.Parameters.DismissStaleReviewsOnPush = false
	noBypass.Parameters.RequireCodeOwnerReview = true
	r = combineReview(&reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 1, DismissesStaleReviews: true, BypassPullRequestAllowances: &totalCount{}}, []reviewRule{noBypass}, false)
	require.Equal(t, codefix.GateVulngraphApproval, codefix.DecideGate(r, asset.CodeownersAbsent).Kind)
	noBypass.Parameters.DismissStaleReviewsOnPush = true
	noBypass.Parameters.RequireCodeOwnerReview = true

	r = combineReview(&reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 1, BypassPullRequestAllowances: &totalCount{}}, []reviewRule{withBypass}, false)
	require.Equal(t, 1, r.BypassCount)
	require.Equal(t, asset.ReviewUnknown, r.AdminEnforced)
	require.NotEmpty(t, codefix.DecideGate(r, asset.CodeownersMatched).Warnings)

	withBypass.RepositoryRuleset.BypassActors = nil
	r = combineReview(nil, []reviewRule{withBypass}, false)
	require.Equal(t, codefix.GateVulngraphApproval, codefix.DecideGate(r, asset.CodeownersMatched).Kind)
	r = combineReview(nil, []reviewRule{withBypass, noBypass}, false)
	require.Empty(t, codefix.DecideGate(r, asset.CodeownersMatched).Warnings)
}

// reviewFake serves the review query: per repo, the defaultBranchRef the test
// names, an error, or nothing.
type reviewFake struct {
	refs     map[string]any // by full name: the defaultBranchRef value (nil = null)
	forbid   map[string]bool
	rejected bool
	mu       sync.Mutex // the collector's requests run concurrently
	requests int
}

func (f *reviewFake) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Query string `json:"query"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&in))
		f.mu.Lock()
		f.requests++
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if f.rejected {
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"data": nil, "errors": []map[string]any{{"message": "rejected"}}}))
			return
		}
		data := map[string]any{}
		var errs []map[string]any
		for _, m := range bpQueryRe.FindAllStringSubmatch(in.Query, -1) {
			alias, full := m[1], m[2]+"/"+m[3]
			if f.forbid[full] {
				data[alias] = nil
				errs = append(errs, map[string]any{"type": "FORBIDDEN", "path": []any{alias}})
				continue
			}
			data[alias] = map[string]any{"defaultBranchRef": f.refs[full]}
		}
		out := map[string]any{"data": data}
		if len(errs) > 0 {
			out["errors"] = errs
		}
		require.NoError(t, json.NewEncoder(w).Encode(out))
	}
}

func reviewServer(t *testing.T, f *reviewFake) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /graphql", f.handler(t))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func prRuleJSON(enforcement string, bypass int) map[string]any {
	return map[string]any{
		"type":              "PULL_REQUEST",
		"repositoryRuleset": map[string]any{"enforcement": enforcement, "bypassActors": map[string]any{"totalCount": bypass}},
		"parameters":        map[string]any{"requiredApprovingReviewCount": 1, "requireCodeOwnerReview": false},
	}
}

func ref(classic any, rules []map[string]any, more bool) map[string]any {
	return map[string]any{
		"branchProtectionRule": classic,
		"rules":                map[string]any{"pageInfo": map[string]any{"hasNextPage": more}, "nodes": rules},
	}
}

func TestCollectReviewRequirements_ParsesProtectionAndRulesets(t *testing.T) {
	f := &reviewFake{
		refs: map[string]any{
			"org/classic": ref(map[string]any{"requiresApprovingReviews": true, "requiredApprovingReviewCount": 2, "requiresCodeOwnerReviews": true,
				"dismissesStaleReviews": true, "isAdminEnforced": true, "bypassPullRequestAllowances": map[string]any{"totalCount": 0}}, nil, false),
			"org/ruleset": ref(nil, []map[string]any{prRuleJSON("ACTIVE", 0)}, false),
			"org/bypass":  ref(nil, []map[string]any{prRuleJSON("ACTIVE", 2)}, false),
			"org/eval":    ref(nil, []map[string]any{prRuleJSON("EVALUATE", 0)}, false),
			"org/open":    ref(nil, nil, false),
			"org/long":    ref(nil, nil, true),
			"org/null":    nil,
			"org/noreviw": ref(map[string]any{"requiresApprovingReviews": false}, nil, false),
		},
		forbid: map[string]bool{"org/denied": true},
	}
	srv := reviewServer(t, f)
	c := newTestCollector(srv)
	repos := append(bpRepos("org/classic", "org/ruleset", "org/bypass", "org/eval", "org/open", "org/long", "org/null", "org/denied", "org/unobserved", "org/noreviw"),
		repo{FullName: "org/archived", DefaultBranch: "main", Archived: true}, repo{FullName: "org/nobranch"})
	bp := map[string]string{}
	for _, r := range repos {
		if r.FullName != "org/unobserved" {
			bp[r.FullName] = branchProtectionEnabled
		}
	}

	got, _ := c.collectReviewRequirements(context.Background(), srv.URL, "tok", repos, bp)

	require.Equal(t, asset.ReviewRequirement{State: asset.ReviewRequired, Count: 2, CodeOwner: true, Source: asset.ReviewSourceBranchProtection,
		AdminEnforced: asset.ReviewRequired, DismissesStale: true, BypassKnown: true}, got["org/classic"])
	require.Equal(t, asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceRuleset, AdminEnforced: asset.ReviewRequired,
		BypassKnown: true}, got["org/ruleset"])
	require.Equal(t, asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceRuleset, AdminEnforced: asset.ReviewUnknown, BypassKnown: true, BypassCount: 2}, got["org/bypass"])
	require.Equal(t, asset.ReviewNotRequired, got["org/eval"].State, "an evaluate-only ruleset enforces nothing")
	require.Equal(t, asset.ReviewNotRequired, got["org/open"].State, "a readable branch with no review rule is an observation")
	require.Equal(t, asset.ReviewNotRequired, got["org/noreviw"].State)
	for _, unknown := range []string{"org/long", "org/null", "org/denied", "org/unobserved"} {
		require.Equal(t, asset.UnknownReview(), got[unknown], "%s was not read and must be unknown, never false", unknown)
	}
	require.NotContains(t, got, "org/archived")
	require.NotContains(t, got, "org/nobranch")
}

func TestCollectReviewRequirements_ARejectedQueryIsUnknownNotFalse(t *testing.T) {
	f := &reviewFake{rejected: true}
	srv := reviewServer(t, f)
	c := newTestCollector(srv)
	repos := bpRepos("org/a", "org/b")
	got, _ := c.collectReviewRequirements(context.Background(), srv.URL, "tok", repos, map[string]string{"org/a": "enabled", "org/b": "disabled"})
	require.Equal(t, map[string]asset.ReviewRequirement{"org/a": asset.UnknownReview(), "org/b": asset.UnknownReview()}, got)
}

func TestCollectReviewRequirements_NoProtectionObservationMeansNoQuery(t *testing.T) {
	f := &reviewFake{refs: map[string]any{}}
	srv := reviewServer(t, f)
	c := newTestCollector(srv)
	got, _ := c.collectReviewRequirements(context.Background(), srv.URL, "tok", bpRepos("org/a"), map[string]string{})
	require.Equal(t, asset.UnknownReview(), got["org/a"])
	require.Zero(t, f.requests, "a discarded protection read (a permission gap) must not be second-guessed by a query")
}

func TestCollectReviewRequirements_BatchesByReviewBatchSize(t *testing.T) {
	names := make([]string, 250)
	bp := map[string]string{}
	for i := range names {
		names[i] = "org/r" + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26))
		bp[names[i]] = branchProtectionEnabled
	}
	f := &reviewFake{refs: map[string]any{}}
	srv := reviewServer(t, f)
	c := newTestCollector(srv)
	_, _ = c.collectReviewRequirements(context.Background(), srv.URL, "tok", bpRepos(names...), bp)
	require.Equal(t, (250+reviewBatchSize-1)/reviewBatchSize, f.requests)
}
