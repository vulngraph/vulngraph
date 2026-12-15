package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func pullRequestRule(count int, codeowner bool) reviewRule {
	r := reviewRule{Type: "PULL_REQUEST"}
	r.Parameters = &struct {
		RequiredApprovingReviewCount int  `json:"requiredApprovingReviewCount"`
		RequireCodeOwnerReview       bool `json:"requireCodeOwnerReview"`
		DismissStaleReviewsOnPush    bool `json:"dismissStaleReviewsOnPush"`
	}{RequiredApprovingReviewCount: count, RequireCodeOwnerReview: codeowner}
	return r
}

func TestCombineReview(t *testing.T) {
	for _, tc := range []struct {
		name      string
		classic   *reviewClassic
		rules     []reviewRule
		truncated bool
		want      asset.ReviewRequirement
	}{
		{
			name:    "classic rule with two reviews and code owners",
			classic: &reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 2, RequiresCodeOwnerReviews: true, IsAdminEnforced: true, DismissesStaleReviews: true},
			want: asset.ReviewRequirement{State: asset.ReviewRequired, Count: 2, CodeOwner: true, Source: asset.ReviewSourceBranchProtection,
				AdminEnforced: asset.ReviewRequired, DismissesStale: true},
		},
		{
			name:    "classic rule that asks for no review",
			classic: &reviewClassic{RequiresApprovingReviews: false, RequiredApprovingReviewCount: 2},
			want:    asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewNotRequired},
		},
		{
			name:    "classic rule that requires reviews but a count of zero",
			classic: &reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 0},
			want:    asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewNotRequired},
		},
		{
			name:  "ruleset only",
			rules: []reviewRule{pullRequestRule(1, true)},
			want:  asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, CodeOwner: true, Source: asset.ReviewSourceRuleset, AdminEnforced: asset.ReviewUnknown},
		},
		{
			name:    "both: the strictest of each wins",
			classic: &reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 1},
			rules:   []reviewRule{pullRequestRule(3, true), pullRequestRule(2, false)},
			want: asset.ReviewRequirement{State: asset.ReviewRequired, Count: 3, CodeOwner: true, Source: asset.ReviewSourceBoth,
				AdminEnforced: asset.ReviewNotRequired},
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
			want:      asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceRuleset, AdminEnforced: asset.ReviewUnknown},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, combineReview(tc.classic, tc.rules, tc.truncated))
		})
	}
}

// reviewFake serves the review query: per repo, the defaultBranchRef the test
// names, an error, or nothing.
type reviewFake struct {
	refs     map[string]any // by full name: the defaultBranchRef value (nil = null)
	forbid   map[string]bool
	rejected bool
	requests int
}

func (f *reviewFake) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Query string `json:"query"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&in))
		f.requests++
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
				"dismissesStaleReviews": true, "isAdminEnforced": true}, nil, false),
			"org/ruleset": ref(nil, []map[string]any{{"type": "PULL_REQUEST", "parameters": map[string]any{
				"requiredApprovingReviewCount": 1, "requireCodeOwnerReview": false}}}, false),
			"org/open":    ref(nil, nil, false),
			"org/long":    ref(nil, nil, true),
			"org/null":    nil,
			"org/noreviw": ref(map[string]any{"requiresApprovingReviews": false}, nil, false),
		},
		forbid: map[string]bool{"org/denied": true},
	}
	srv := reviewServer(t, f)
	c := newTestCollector(srv)
	repos := append(bpRepos("org/classic", "org/ruleset", "org/open", "org/long", "org/null", "org/denied", "org/unobserved", "org/noreviw"),
		repo{FullName: "org/archived", DefaultBranch: "main", Archived: true}, repo{FullName: "org/nobranch"})
	bp := map[string]string{}
	for _, r := range repos {
		if r.FullName != "org/unobserved" {
			bp[r.FullName] = branchProtectionEnabled
		}
	}

	got := c.collectReviewRequirements(context.Background(), srv.URL, "tok", repos, bp)

	require.Equal(t, asset.ReviewRequirement{State: asset.ReviewRequired, Count: 2, CodeOwner: true, Source: asset.ReviewSourceBranchProtection,
		AdminEnforced: asset.ReviewRequired, DismissesStale: true}, got["org/classic"])
	require.Equal(t, asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceRuleset, AdminEnforced: asset.ReviewUnknown}, got["org/ruleset"])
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
	got := c.collectReviewRequirements(context.Background(), srv.URL, "tok", repos, map[string]string{"org/a": "enabled", "org/b": "disabled"})
	require.Equal(t, map[string]asset.ReviewRequirement{"org/a": asset.UnknownReview(), "org/b": asset.UnknownReview()}, got)
}

func TestCollectReviewRequirements_NoProtectionObservationMeansNoQuery(t *testing.T) {
	f := &reviewFake{refs: map[string]any{}}
	srv := reviewServer(t, f)
	c := newTestCollector(srv)
	got := c.collectReviewRequirements(context.Background(), srv.URL, "tok", bpRepos("org/a"), map[string]string{})
	require.Equal(t, asset.UnknownReview(), got["org/a"])
	require.Zero(t, f.requests, "a discarded protection read (a permission gap) must not be second-guessed by a query")
}

func TestCollectReviewRequirements_BatchesByHundred(t *testing.T) {
	names := make([]string, 250)
	bp := map[string]string{}
	for i := range names {
		names[i] = "org/r" + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26))
		bp[names[i]] = branchProtectionEnabled
	}
	f := &reviewFake{refs: map[string]any{}}
	srv := reviewServer(t, f)
	c := newTestCollector(srv)
	c.collectReviewRequirements(context.Background(), srv.URL, "tok", bpRepos(names...), bp)
	require.Equal(t, 3, f.requests)
}
