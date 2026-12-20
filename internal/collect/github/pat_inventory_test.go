package github

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/checks"
)

var patNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

// patJSON builds one token listing row. A field set to "-" is left out of the row.
func patJSON(id int, fields map[string]string) string {
	row := map[string]string{
		"id":                   fmt.Sprint(id),
		"owner":                `{"login":"alice"}`,
		"repository_selection": `"subset"`,
		"permissions":          `{"organization":{},"repository":{"metadata":"read"},"other":{}}`,
		"access_granted_at":    `"2026-12-01T00:00:00Z"`,
		"token_id":             fmt.Sprint(900 + id),
		"token_name":           `"ci token"`,
		"token_expired":        `false`,
		"token_expires_at":     `"2027-06-01T00:00:00Z"`,
		"token_last_used_at":   `"2026-12-10T00:00:00Z"`,
	}
	for k, v := range fields {
		row[k] = v
	}
	var parts []string
	for k, v := range row {
		if v != "-" {
			parts = append(parts, fmt.Sprintf("%q:%s", k, v))
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func parsePAT(t *testing.T, fields map[string]string) patGrant {
	t.Helper()
	var g patGrant
	require.NoError(t, json.Unmarshal([]byte(patJSON(1, fields)), &g))
	return g
}

func TestPATPosture(t *testing.T) {
	all := []string{"no_expiry", "all_repos", "admin_scope", "stale"}
	for _, tc := range []struct {
		name   string
		fields map[string]string
		want   map[string]string
		absent string
	}{
		{"healthy token", nil, map[string]string{"no_expiry": "false", "all_repos": "false", "admin_scope": "false", "stale": "false"}, ""},
		{"explicit null expiry never expires", map[string]string{"token_expires_at": `null`}, map[string]string{"no_expiry": "true"}, ""},
		{"expiry not returned is unknown", map[string]string{"token_expires_at": "-"}, nil, "no_expiry"},
		{"expiry unparseable is unknown", map[string]string{"token_expires_at": `"soon"`}, nil, "no_expiry"},
		{"all repositories", map[string]string{"repository_selection": `"all"`}, map[string]string{"all_repos": "true"}, ""},
		{"no repositories", map[string]string{"repository_selection": `"none"`}, map[string]string{"all_repos": "false"}, ""},
		{"selection not returned is unknown", map[string]string{"repository_selection": "-"}, nil, "all_repos"},
		{"repository contents write", map[string]string{"permissions": `{"repository":{"contents":"write"}}`}, map[string]string{"admin_scope": "true"}, ""},
		{"repository administration admin", map[string]string{"permissions": `{"organization":{},"repository":{"administration":"admin"}}`}, map[string]string{"admin_scope": "true"}, ""},
		{"organization administration written without the prefix", map[string]string{"permissions": `{"organization":{"administration":"write"},"repository":{}}`}, map[string]string{"admin_scope": "true"}, ""},
		{"organization members write", map[string]string{"permissions": `{"organization":{"members":"write"},"repository":{}}`}, map[string]string{"admin_scope": "true"}, ""},
		{"organization secrets written with the prefix", map[string]string{"permissions": `{"organization":{"organization_secrets":"write"},"repository":{}}`}, map[string]string{"admin_scope": "true"}, ""},
		{"read access to the same permissions", map[string]string{"permissions": `{"organization":{"administration":"read","members":"read"},"repository":{"contents":"read","workflows":"read"}}`}, map[string]string{"admin_scope": "false"}, ""},
		{"low-risk write", map[string]string{"permissions": `{"organization":{},"repository":{"issues":"write","pull_requests":"write"}}`}, map[string]string{"admin_scope": "false"}, ""},
		{"a repository name is not an organization name", map[string]string{"permissions": `{"organization":{"contents":"write"},"repository":{}}`}, map[string]string{"admin_scope": "false"}, ""},
		{"organization-only write proves the gap", map[string]string{"permissions": `{"organization":{"members":"write"}}`}, map[string]string{"admin_scope": "true"}, ""},
		{"repository-only clean is unknown", map[string]string{"permissions": `{"repository":{"issues":"read"}}`}, nil, "admin_scope"},
		{"organization-only clean is unknown", map[string]string{"permissions": `{"organization":{"members":"read"}}`}, nil, "admin_scope"},
		{"permissions not returned is unknown", map[string]string{"permissions": "-"}, nil, "admin_scope"},
		{"permissions null is unknown", map[string]string{"permissions": `null`}, nil, "admin_scope"},
		{"empty permissions object is unknown", map[string]string{"permissions": `{}`}, nil, "admin_scope"},
		{"null repository scope is unknown", map[string]string{"permissions": `{"organization":{},"repository":null}`}, nil, "admin_scope"},
		{"null organization scope with a write still proves the gap", map[string]string{"permissions": `{"organization":null,"repository":{"contents":"write"}}`}, map[string]string{"admin_scope": "true"}, ""},
		{"null organization scope and clean is unknown", map[string]string{"permissions": `{"organization":null,"repository":{"issues":"read"}}`}, nil, "admin_scope"},
		{"empty scopes are a real empty grant", map[string]string{"permissions": `{"organization":{},"repository":{}}`}, map[string]string{"admin_scope": "false"}, ""},
		{"organization token write", map[string]string{"permissions": `{"organization":{"personal_access_tokens":"write"},"repository":{}}`}, map[string]string{"admin_scope": "true"}, ""},
		{"organization dependabot secrets write", map[string]string{"permissions": `{"organization":{"dependabot_secrets":"write"},"repository":{}}`}, map[string]string{"admin_scope": "true"}, ""},
		{"unused for 91 days", map[string]string{"token_last_used_at": `"2026-09-19T00:00:00Z"`}, map[string]string{"stale": "true"}, ""},
		{"used 89 days ago", map[string]string{"token_last_used_at": `"2026-09-22T00:00:00Z"`}, map[string]string{"stale": "false"}, ""},
		{"never used and approved long ago", map[string]string{"token_last_used_at": `null`, "access_granted_at": `"2026-01-01T00:00:00Z"`}, map[string]string{"stale": "true"}, ""},
		{"never used but approved recently", map[string]string{"token_last_used_at": `null`}, map[string]string{"stale": "false"}, ""},
		{"never used and approval time unknown", map[string]string{"token_last_used_at": `null`, "access_granted_at": "-"}, nil, "stale"},
		{"last use not returned is unknown", map[string]string{"token_last_used_at": "-"}, nil, "stale"},
		{"last use unparseable is unknown", map[string]string{"token_last_used_at": `"x"`}, nil, "stale"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := patPosture(parsePAT(t, tc.fields), patNow)
			for key, want := range tc.want {
				require.Equal(t, want, got[key], key)
			}
			if tc.absent != "" {
				require.NotContains(t, got, tc.absent)
				for _, key := range all {
					if key != tc.absent {
						require.Contains(t, got, key, "the other keys are unaffected")
					}
				}
			}
		})
	}
}

func TestPATPosture_ExpiredTokenHasNoGap(t *testing.T) {
	got := patPosture(parsePAT(t, map[string]string{
		"token_expired": `true`, "token_expires_at": `"2026-01-01T00:00:00Z"`, "repository_selection": `"all"`,
		"permissions": `{"organization":{},"repository":{"administration":"write"}}`, "token_last_used_at": `null`, "access_granted_at": `"2025-01-01T00:00:00Z"`,
	}), patNow)
	require.Equal(t, map[string]string{"no_expiry": "false", "all_repos": "false", "admin_scope": "false", "stale": "false"}, got)
}

func TestPATPosture_ExpiredTokenIsCleanWhateverElseIsAbsent(t *testing.T) {
	want := map[string]string{"no_expiry": "false", "all_repos": "false", "admin_scope": "false", "stale": "false"}
	for _, absent := range []string{"token_expires_at", "token_last_used_at", "access_granted_at", "permissions", "repository_selection"} {
		t.Run("without "+absent, func(t *testing.T) {
			got := patPosture(parsePAT(t, map[string]string{"token_expired": `true`, absent: "-"}), patNow)
			require.Equal(t, want, got)
		})
	}
	t.Run("without an organization scope", func(t *testing.T) {
		got := patPosture(parsePAT(t, map[string]string{"token_expired": `true`, "permissions": `{"repository":{"administration":"write"}}`}), patNow)
		require.Equal(t, want, got)
	})
}

func TestPATPosture_UnknownStandingWritesNothing(t *testing.T) {
	got := patPosture(parsePAT(t, map[string]string{"token_expired": "-", "repository_selection": `"all"`, "token_expires_at": `null`}), patNow)
	require.Empty(t, got, "a token whose expiry state is not returned could be expired: no key says it is not")
}

func TestPATChecks(t *testing.T) {
	g := parsePAT(t, map[string]string{
		"token_expires_at": `null`, "repository_selection": `"all"`, "permissions": `{"organization":{},"repository":{"administration":"write"}}`,
		"token_last_used_at": `null`, "access_granted_at": `"2025-01-01T00:00:00Z"`,
	})
	assets, _ := patAssets("https://api.github.com", "org", []patGrant{g}, nil, patNow)
	require.Len(t, assets, 1)
	for _, id := range []string{"github-pat-no-expiry", "github-pat-all-repos", "github-pat-admin-scope", "github-pat-stale"} {
		c, ok := checks.Default().ByID(id)
		require.True(t, ok, id)
		require.True(t, c.Violates(assets[0]), id)
		require.True(t, c.Evaluable(assets[0]), id)
	}
	healthy, _ := patAssets("https://api.github.com", "org", []patGrant{parsePAT(t, nil)}, nil, patNow)
	for _, id := range []string{"github-pat-no-expiry", "github-pat-all-repos", "github-pat-admin-scope", "github-pat-stale"} {
		c, _ := checks.Default().ByID(id)
		require.False(t, c.Violates(healthy[0]), id)
		require.True(t, c.Evaluable(healthy[0]), id)
	}
	unknown, _ := patAssets("https://api.github.com", "org", []patGrant{parsePAT(t, map[string]string{"token_expired": "-"})}, nil, patNow)
	for _, id := range []string{"github-pat-no-expiry", "github-pat-all-repos", "github-pat-admin-scope", "github-pat-stale"} {
		c, _ := checks.Default().ByID(id)
		require.False(t, c.Violates(unknown[0]), id)
		require.False(t, c.Evaluable(unknown[0]), id)
	}
}

func TestFlatPermissions(t *testing.T) {
	g := parsePAT(t, map[string]string{"permissions": `{"organization":{"members":"read"},"repository":{"contents":"write"},"other":{"x":"read"}}`})
	require.Equal(t, map[string]string{"organization:members": "read", "repository:contents": "write", "other:x": "read"}, flatPermissions(*g.Permissions))
}

func patListing(rows ...string) orgResponse {
	return fixed(200, "["+strings.Join(rows, ",")+"]")
}

func TestCollectPATs_AssetsMetadataAndEdges(t *testing.T) {
	responses := vulnerableOrg()
	responses["/orgs/org/personal-access-tokens"] = patListing(
		patJSON(7, map[string]string{"token_expires_at": `null`}),
		patJSON(8, map[string]string{"repository_selection": `"all"`}),
		patJSON(9, map[string]string{"repository_selection": `"none"`}),
	)
	responses["/orgs/org/personal-access-tokens/7/repositories"] = fixed(200, `[{"full_name":"org/repo0"},{"full_name":"org/not-visible"}]`)
	res, f := collectOrg(t, allOrgPermissions, responses)

	pats := assetsOfType(res, "github_pat")
	require.Len(t, pats, 3)
	byID := map[string]map[string]string{}
	for _, a := range pats {
		byID[a.ID] = a.Metadata
	}
	m := byID[pid(f, 7)]
	require.Equal(t, "org", m["organization"])
	require.Equal(t, "7", m["pat_id"])
	require.Equal(t, "alice", m["owner"])
	require.Equal(t, "subset", m["repository_selection"])
	require.Equal(t, "true", m["no_expiry"])
	require.Equal(t, "2027-06-01T00:00:00Z", byID[pid(f, 8)]["token_expires_at"])
	require.NotContains(t, m, "token_expires_at", "a token that never expires has no expiry time")
	require.JSONEq(t, `{"repository:metadata":"read"}`, m["permissions"])
	require.Equal(t, "complete", m["repositories_coverage"])
	require.Equal(t, "true", byID[pid(f, 8)]["all_repos"])
	require.NotContains(t, byID[pid(f, 8)], "repositories_coverage", "an all-repositories token is not enumerated")

	var edges []string
	for _, e := range res.Edges {
		if e.SrcType == "github_pat" {
			edges = append(edges, e.SrcID+">"+e.DstID+" "+e.EdgeType+" "+e.Properties["coverage"])
		}
	}
	require.Equal(t, []string{pid(f, 7) + ">org/repo0 github_grant_repository complete"}, edges, "only repositories the installation lists get an edge")
	require.Equal(t, 1, f.hits["/orgs/org/personal-access-tokens/7/repositories"])
	require.Zero(t, f.hits["/orgs/org/personal-access-tokens/8/repositories"])
	require.True(t, completedTypes(res)["github_pat"])
}

func TestCollectPATs_ScopeThatCouldNotBeReadWritesNoEdgeAndNoCoverage(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			responses := vulnerableOrg()
			responses["/orgs/org/personal-access-tokens"] = patListing(patJSON(7, nil))
			responses["/orgs/org/personal-access-tokens/7/repositories"] = fixed(status, `{}`)
			res, _ := collectOrg(t, allOrgPermissions, responses)
			pat := assetsOfType(res, "github_pat")[0]
			require.NotContains(t, pat.Metadata, "repositories_coverage")
			for _, e := range res.Edges {
				require.NotEqual(t, "github_pat", e.SrcType)
			}
			require.True(t, completedTypes(res)["github_pat"], "the token list itself was read in full")
		})
	}
}

func TestCollectPATs_LongRepositoryListIsPartial(t *testing.T) {
	var rows []string
	for i := range perPage {
		rows = append(rows, fmt.Sprintf(`{"full_name":"org/x%d"}`, i))
	}
	rows[0] = `{"full_name":"org/repo1"}`
	responses := vulnerableOrg()
	responses["/orgs/org/personal-access-tokens"] = patListing(patJSON(7, nil))
	responses["/orgs/org/personal-access-tokens/7/repositories"] = fixed(200, "["+strings.Join(rows, ",")+"]")
	res, f := collectOrg(t, allOrgPermissions, responses)
	require.Equal(t, maxPATRepoPages, f.hits["/orgs/org/personal-access-tokens/7/repositories"])
	require.Equal(t, "partial", assetsOfType(res, "github_pat")[0].Metadata["repositories_coverage"])
	var coverage []string
	for _, e := range res.Edges {
		if e.SrcType == "github_pat" {
			coverage = append(coverage, e.Properties["coverage"])
		}
	}
	require.Equal(t, []string{"observed_intersection"}, coverage)
}

func TestCollectPATs_ExpiredTokenGetsNoEdges(t *testing.T) {
	responses := vulnerableOrg()
	responses["/orgs/org/personal-access-tokens"] = patListing(patJSON(7, map[string]string{"token_expired": `true`}))
	responses["/orgs/org/personal-access-tokens/7/repositories"] = fixed(200, `[{"full_name":"org/repo0"}]`)
	res, _ := collectOrg(t, allOrgPermissions, responses)
	for _, e := range res.Edges {
		require.NotEqual(t, "github_pat", e.SrcType)
	}
}

func TestCollectPATs_ListingThatIsNotWholeClaimsNoCompleteness(t *testing.T) {
	page := func(r *http.Request) string { return r.URL.Query().Get("page") }
	full := make([]string, perPage)
	for i := range full {
		full[i] = patJSON(i+1, map[string]string{"repository_selection": `"none"`})
	}
	for name, response := range map[string]orgResponse{
		"first page forbidden": fixed(403, `{}`),
		"not a list":           fixed(200, `{"message":"x"}`),
		"second page fails": func(r *http.Request) (int, string) {
			if page(r) == "1" {
				return 200, "[" + strings.Join(full, ",") + "]"
			}
			return 502, `{}`
		},
		"duplicate id":      patListing(patJSON(1, nil), patJSON(1, nil)),
		"row without id":    patListing(patJSON(1, nil), patJSON(0, nil)),
		"row without owner": patListing(patJSON(2, map[string]string{"owner": `{}`})),
		"unknown selection": patListing(patJSON(2, map[string]string{"repository_selection": `"some"`})),
		"never a short page": func(r *http.Request) (int, string) {
			rows := make([]string, perPage)
			for i := range rows {
				rows[i] = patJSON((atoiPage(page(r))-1)*perPage+i+1, map[string]string{"repository_selection": `"none"`})
			}
			return 200, "[" + strings.Join(rows, ",") + "]"
		},
	} {
		t.Run(name, func(t *testing.T) {
			responses := vulnerableOrg()
			responses["/orgs/org/personal-access-tokens"] = response
			res, _ := collectOrg(t, allOrgPermissions, responses)
			require.False(t, completedTypes(res)["github_pat"], "a token missing from a partial list is not gone")
			require.True(t, completedTypes(res)["github_org"])
			require.JSONEq(t, `["personal_access_tokens"]`, orgOf(t, res).Metadata["unread"])
		})
	}
}

func atoiPage(s string) int {
	var n int
	_, _ = fmt.Sscan(s, &n)
	return n
}

func TestCollectPATs_PagesAreBounded(t *testing.T) {
	responses := vulnerableOrg()
	responses["/orgs/org/personal-access-tokens"] = func(r *http.Request) (int, string) {
		rows := make([]string, perPage)
		for i := range rows {
			rows[i] = patJSON((atoiPage(r.URL.Query().Get("page"))-1)*perPage+i+1, map[string]string{"repository_selection": `"none"`})
		}
		return 200, "[" + strings.Join(rows, ",") + "]"
	}
	_, f := collectOrg(t, allOrgPermissions, responses)
	require.Equal(t, maxPATPages, f.hits["/orgs/org/personal-access-tokens"])
}

func TestCollectPATs_RepositoryReadsAreBounded(t *testing.T) {
	rows := make([]string, 0, patRepoReads+20)
	for i := 1; i <= patRepoReads+20; i++ {
		rows = append(rows, patJSON(i, nil))
	}
	responses := vulnerableOrg()
	responses["/orgs/org/personal-access-tokens"] = patListing(rows...)
	for i := 1; i <= patRepoReads+20; i++ {
		responses[fmt.Sprintf("/orgs/org/personal-access-tokens/%d/repositories", i)] = fixed(200, `[]`)
	}
	res, f := collectOrg(t, allOrgPermissions, responses)
	reads := 0
	for path := range f.hits {
		if strings.HasSuffix(path, "/repositories") {
			reads++
		}
	}
	require.Equal(t, patRepoReads, reads)
	covered := 0
	for _, a := range assetsOfType(res, "github_pat") {
		if _, ok := a.Metadata["repositories_coverage"]; ok {
			covered++
		}
	}
	require.Equal(t, patRepoReads, covered, "a token past the budget has an unknown scope, not an empty one")
}

func pid(f *orgFake, id int64) string { return patAssetID(f.base, "org", id) }
