package note

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type fakeAttribution struct {
	accounts []string
	att      map[string]asset.AccountAttribution
	errs     map[string]error
	listErr  error
	readErr  error
	reads    int
	after    []string
	limits   []int
}

func (f *fakeAttribution) AttributedAccounts(_ context.Context, after string, min, limit int) ([]string, error) {
	f.after = append(f.after, after)
	f.limits = append(f.limits, limit)
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []string
	for _, a := range f.accounts {
		if a > after && len(out) < limit {
			out = append(out, a)
		}
	}
	return out, nil
}

// AccountAttributions answers like the rollup read: an account with an error in errs
// has no current rollup, and is left out.
func (f *fakeAttribution) AccountAttributions(_ context.Context, accounts []string) (map[string]asset.AccountAttribution, error) {
	f.reads++
	if f.readErr != nil {
		return nil, f.readErr
	}
	out := map[string]asset.AccountAttribution{}
	for _, a := range accounts {
		if f.errs[a] == nil {
			out[a] = f.att[a]
		}
	}
	return out, nil
}

func samples(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s-%d", prefix, i)
	}
	return out
}

func bigAccount(groups ...asset.AttributionGroup) asset.AccountAttribution {
	return asset.AccountAttribution{NewestSeen: testNow.Add(-time.Hour), Groups: groups}
}

func suggestService(src *fakeAttribution) (*Service, *fakeRepo) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	return svc.WithAttribution(src), repo
}

func TestSuggestions_DominantRepoAndTeam(t *testing.T) {
	src := &fakeAttribution{accounts: []string{"111"}, att: map[string]asset.AccountAttribution{
		"111": bigAccount(
			asset.AttributionGroup{Repo: "acme/infra", Team: "payments", Resources: 80, Samples: samples("ok", 5)},
			asset.AttributionGroup{Repo: "github.com/acme/legacy.git", Team: "data", Resources: 15, Samples: samples("legacy", 5)},
			asset.AttributionGroup{Repo: "acme/misc", Team: "", Resources: 5, Samples: samples("misc", 5)},
		),
	}}
	svc, _ := suggestService(src)
	page, err := svc.Suggestions(context.Background(), "", 20)
	require.NoError(t, err)

	require.Len(t, page.Items, 2)
	repo, team := page.Items[0], page.Items[1]
	require.Equal(t, RelationDeploysFrom, repo.Relation)
	require.JSONEq(t, `{"repo":"acme/infra"}`, string(repo.Value))
	require.Equal(t, "80 of 100 resources", repo.Coverage())
	require.Equal(t, []SuggestionException{
		{"legacy-0", "github.com/acme/legacy.git", "data"}, {"legacy-1", "github.com/acme/legacy.git", "data"},
		{"legacy-2", "github.com/acme/legacy.git", "data"}, {"legacy-3", "github.com/acme/legacy.git", "data"},
		{"legacy-4", "github.com/acme/legacy.git", "data"},
	}, repo.Exceptions, "at most five examples, from the groups that disagree")

	require.Equal(t, RelationAccountableTeam, team.Relation)
	require.JSONEq(t, `{"team":"payments"}`, string(team.Value))
	require.Equal(t, "80 of 100 resources", team.Coverage(), "coverage is against every attributed resource, not only those whose team was read")
	require.Equal(t, "legacy-0", team.Exceptions[0].AssetID)
	for _, e := range team.Exceptions {
		require.NotEqual(t, "misc", e.Repo, "a resource with no readable team is not an exception to a team")
	}
}

func TestSuggestions_ThresholdsAndBounds(t *testing.T) {
	two := func(top, other int) asset.AccountAttribution {
		return bigAccount(
			asset.AttributionGroup{Repo: "acme/infra", Resources: top, Samples: samples("a", 2)},
			asset.AttributionGroup{Repo: "acme/other", Resources: other, Samples: samples("b", 2)},
		)
	}
	cases := []struct {
		name string
		att  asset.AccountAttribution
		want int
	}{
		{"exactly the suggest share", two(80, 20), 1},
		{"just under the suggest share", two(79, 21), 0},
		{"exactly the minimum resources", two(20, 0), 1},
		{"under the minimum resources", two(19, 0), 0},
		{"no resources", bigAccount(), 0},
		{"account not seen recently", asset.AccountAttribution{NewestSeen: testNow.Add(-72 * time.Hour), Groups: two(90, 10).Groups}, 0},
		{"account never seen", asset.AccountAttribution{Groups: two(90, 10).Groups}, 0},
		{"too many groups to know", asset.AccountAttribution{NewestSeen: testNow, Truncated: true, Groups: two(90, 10).Groups}, 0},
		{"repo that is not owner/name", bigAccount(asset.AttributionGroup{Repo: "infra", Resources: 30}), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := suggestService(&fakeAttribution{accounts: []string{"111"}, att: map[string]asset.AccountAttribution{"111": tc.att}})
			page, err := svc.Suggestions(context.Background(), "", 20)
			require.NoError(t, err)
			require.Len(t, page.Items, tc.want)
		})
	}
}

func TestSuggestions_ATeamNeedsItsShareOfEveryAttributedResource(t *testing.T) {
	att := bigAccount(
		asset.AttributionGroup{Repo: "acme/infra", Team: "payments", Resources: 100, Samples: samples("a", 1)},
		asset.AttributionGroup{Repo: "acme/infra", Team: "", Resources: 900, Samples: samples("b", 1)},
	)
	svc, _ := suggestService(&fakeAttribution{accounts: []string{"111"}, att: map[string]asset.AccountAttribution{"111": att}})
	page, err := svc.Suggestions(context.Background(), "", 20)
	require.NoError(t, err)
	require.Len(t, page.Items, 1, "the repo is suggested; payments is the only readable team but covers 100 of 1000")
	require.Equal(t, RelationDeploysFrom, page.Items[0].Relation)
	require.Equal(t, "1000 of 1000 resources", page.Items[0].Coverage())
}

func TestSuggestions_SkipsValuesAlreadyDeclared(t *testing.T) {
	att := bigAccount(asset.AttributionGroup{Repo: "acme/infra", Team: "payments", Resources: 30, Samples: samples("a", 1)})
	src := &fakeAttribution{accounts: []string{"111", "222"}, att: map[string]asset.AccountAttribution{"111": att, "222": att}}
	svc, repo := suggestService(src)
	ctx := context.Background()
	add := func(relation, account, value string) {
		_, err := svc.Add(auth.ContextWithUser(ctx, auth.User{ID: "u", Email: "a@b.example", Role: auth.RoleAdmin}), claimReq(relation, SubjectAccount, account, value))
		require.NoError(t, err)
	}
	add(RelationDeploysFrom, "111", `{"repo":"ACME/Infra"}`)
	add(RelationAccountableTeam, "111", `{"team":"@acme/Payments"}`)
	add(RelationModuleSource, "222", `{"repo":"acme/infra"}`)
	add(RelationDeploysFrom, "222", `{"repo":"acme/elsewhere"}`)
	require.Len(t, repo.rows, 4)

	page, err := svc.Suggestions(ctx, "", 20)
	require.NoError(t, err)
	var got []string
	for _, s := range page.Items {
		got = append(got, s.Account+":"+s.Relation)
	}
	require.Equal(t, []string{"222:deploys_from", "222:accountable_team"}, got,
		"the same value on the same relation is left out; another repo, or another relation, is not")
}

func TestSuggestions_PagesAccountsAndReportsUnread(t *testing.T) {
	att := bigAccount(asset.AttributionGroup{Repo: "acme/infra", Resources: 30})
	src := &fakeAttribution{
		accounts: []string{"111", "222", "333"},
		att:      map[string]asset.AccountAttribution{"111": att, "222": att, "333": att},
		errs:     map[string]error{"222": errors.New("clickhouse down")},
	}
	svc, _ := suggestService(src)

	first, err := svc.Suggestions(context.Background(), "", 2)
	require.NoError(t, err)
	require.Equal(t, "222", first.Next)
	require.Equal(t, []string{"222"}, first.Unread, "an unreadable account is named, never silently clean")
	require.Len(t, first.Items, 1)
	require.Equal(t, "111", first.Items[0].Account)
	require.Equal(t, []int{3}, src.limits, "one extra account is read to know whether there is another page")
	require.Equal(t, 1, src.reads, "one rollup read covers the page")

	second, err := svc.Suggestions(context.Background(), first.Next, 2)
	require.NoError(t, err)
	require.Empty(t, second.Next)
	require.Len(t, second.Items, 1)
	require.Equal(t, "333", second.Items[0].Account)
}

func TestSuggestions_ListsStaleAndTruncatedAccountsAsUnread(t *testing.T) {
	src := &fakeAttribution{accounts: []string{"111", "222", "333", "444"}, att: map[string]asset.AccountAttribution{
		"111": {NewestSeen: testNow, Truncated: true},
		"222": {NewestSeen: testNow.Add(-72 * time.Hour)},
		"333": {},
		"444": bigAccount(),
	}}
	svc, _ := suggestService(src)
	page, err := svc.Suggestions(context.Background(), "", 20)
	require.NoError(t, err)
	require.Equal(t, []string{"111", "222", "333"}, page.Unread)
	require.Empty(t, page.Items)
	require.False(t, NewSuggestionsResponse(page).SuggestionsKnown)
	require.True(t, NewSuggestionsResponse(SuggestionPage{}).SuggestionsKnown)
}

func TestSuggestions_Errors(t *testing.T) {
	_, err := NewService(newFakeRepo()).Suggestions(context.Background(), "", 20)
	require.ErrorIs(t, err, ErrSuggestionsUnavailable)

	svc, _ := suggestService(&fakeAttribution{})
	for _, limit := range []int{0, -1, MaxSuggestionAccounts + 1} {
		_, err = svc.Suggestions(context.Background(), "", limit)
		require.ErrorIs(t, err, ErrInvalidLimit, limit)
	}
	_, err = svc.Suggestions(context.Background(), "bad cursor!", 20)
	require.ErrorIs(t, err, ErrInvalidCursor)

	boom := errors.New("boom")
	svc, _ = suggestService(&fakeAttribution{accounts: []string{"111"}, readErr: boom})
	_, err = svc.Suggestions(context.Background(), "", 20)
	require.ErrorIs(t, err, boom)
	svc, _ = suggestService(&fakeAttribution{listErr: boom})
	_, err = svc.Suggestions(context.Background(), "", 20)
	require.ErrorIs(t, err, boom)

	svc, repo := suggestService(&fakeAttribution{accounts: []string{"111"}})
	repo.claimsErr = boom
	_, err = svc.Suggestions(context.Background(), "", 20)
	require.ErrorIs(t, err, boom, "a claims read failure is not read as 'nothing declared yet'")
}

func TestSuggestionsHandler(t *testing.T) {
	src := &fakeAttribution{accounts: []string{"111", "222"}, att: map[string]asset.AccountAttribution{
		"111": bigAccount(asset.AttributionGroup{Repo: "acme/infra", Team: "payments", Resources: 25, Samples: samples("x", 1)}),
		"222": bigAccount(),
	}, errs: map[string]error{"222": errors.New("x")}}
	svc, _ := suggestService(src)
	h := NewHandler(svc)
	get := func(query string, scope bool) *httptest.ResponseRecorder {
		req := authed(httptest.NewRequest(http.MethodGet, "/api/notes/suggestions"+query, nil))
		if scope {
			sc, _ := estatescope.New([]string{"111"})
			req = req.WithContext(estatescope.With(req.Context(), sc))
		}
		rec := httptest.NewRecorder()
		h.Suggestions(rec, req)
		return rec
	}

	rec := get("?limit=5", false)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got struct {
		Suggestions []struct {
			Account, Relation, Coverage string
			Value                       map[string]string
			Matching, Total             int
			Exceptions                  []any
		}
		UnreadAccounts []string `json:"unread_accounts"`
		NextCursor     string   `json:"next_cursor"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Len(t, got.Suggestions, 2)
	require.Equal(t, "25 of 25 resources", got.Suggestions[0].Coverage)
	require.Equal(t, map[string]string{"repo": "acme/infra"}, got.Suggestions[0].Value)
	require.NotNil(t, got.Suggestions[0].Exceptions)
	require.Equal(t, []string{"222"}, got.UnreadAccounts)
	require.Empty(t, got.NextCursor)

	for query, detail := range map[string]string{"?limit=0": "limit", "?limit=x": "limit", "?limit=51": "limit", "?cursor=no%20way!": "cursor"} {
		rec = get(query, false)
		require.Equal(t, http.StatusBadRequest, rec.Code, query)
		require.Contains(t, rec.Body.String(), detail)
	}
	require.Equal(t, http.StatusForbidden, get("", true).Code, "a credential limited to some accounts cannot read estate-wide suggestions")

	rec = httptest.NewRecorder()
	NewHandler(NewService(newFakeRepo())).Suggestions(rec, authed(httptest.NewRequest(http.MethodGet, "/api/notes/suggestions", nil)))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestSuggestionsHandler_NonAdmin_403(t *testing.T) {
	svc, _ := suggestService(&fakeAttribution{})
	h := NewHandler(svc)
	gated := auth.RequireRole(auth.RoleAdmin, h.Suggestions)
	req := httptest.NewRequest(http.MethodGet, "/api/notes/suggestions", nil)
	req = req.WithContext(auth.ContextWithUser(req.Context(), auth.User{ID: "u2", Email: "v@b.example", Role: auth.RoleViewer}))
	rec := httptest.NewRecorder()
	gated(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)
}
