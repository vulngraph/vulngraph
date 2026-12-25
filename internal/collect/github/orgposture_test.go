package github

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
)

const allOrgPermissions = `{"metadata":"read","organization_administration":"read","organization_secrets":"read","organization_personal_access_tokens":"read"}`

type orgResponse func(r *http.Request) (int, string)

func fixed(status int, body string) orgResponse {
	return func(*http.Request) (int, string) { return status, body }
}

// orgFake serves an installation of one organization, "org", whose repositories
// are repo0..repoN-1, and the org-level endpoints from responses. A path with
// no response is a 404.
type orgFake struct {
	mu        sync.Mutex
	hits      map[string]int
	responses map[string]orgResponse
	// partialRepos makes the repository list a full first page and a failing second.
	partialRepos bool
	base         string
}

// vulnerableOrg answers every org read with the setting a check flags.
func vulnerableOrg() map[string]orgResponse {
	return map[string]orgResponse{
		"/orgs/org":                              fixed(200, `{"login":"org","two_factor_requirement_enabled":false,"default_repository_permission":"write","members_can_create_public_repositories":true,"members_can_fork_private_repositories":false}`),
		"/orgs/org/actions/permissions":          fixed(200, `{"enabled_repositories":"all","allowed_actions":"all","sha_pinning_required":false}`),
		"/orgs/org/actions/permissions/workflow": fixed(200, `{"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}`),
		"/orgs/org/actions/secrets":              fixed(200, `{"total_count":2,"secrets":[{"name":"DEPLOY","updated_at":"2020-01-01T00:00:00Z","visibility":"all"},{"name":"FRESH","updated_at":"2999-01-01T00:00:00Z","visibility":"selected"}]}`),
		"/orgs/org/personal-access-tokens":       fixed(200, `[]`),
	}
}

func (f *orgFake) serve(t *testing.T, permissions string, repos int) *httptest.Server {
	t.Helper()
	f.hits = map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"token":"ghs_installation_token","permissions":%s}`, permissions)
	})
	mux.HandleFunc("GET /installation/repositories", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("page")
		if f.partialRepos && p == "2" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, `{"repositories":[`)
		if p == "" || p == "1" {
			for i := range repos {
				if i > 0 {
					fmt.Fprint(w, ",")
				}
				fmt.Fprintf(w, `{"name":"repo%d","full_name":"org/repo%d","html_url":"https://gh/org/repo%d","visibility":"private","default_branch":"main","owner":{"login":"org","type":"Organization"}}`, i, i, i)
			}
		}
		fmt.Fprint(w, `]}`)
	})
	mux.HandleFunc("GET /orgs/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/orgs/org/installations") || strings.Contains(r.URL.Path, "-scanning/") {
			http.NotFound(w, r)
			return
		}
		f.mu.Lock()
		f.hits[r.URL.Path]++
		respond, ok := f.responses[r.URL.Path]
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		status, body := respond(r)
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	f.base = srv.URL
	return srv
}

func (f *orgFake) requests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.hits {
		n += c
	}
	return n
}

func collectOrg(t *testing.T, permissions string, responses map[string]orgResponse) (collect.Result, *orgFake) {
	t.Helper()
	f := &orgFake{responses: responses}
	srv := f.serve(t, permissions, 2)
	res, err := newTestCollector(srv).Collect(context.Background(), validConfig(t))
	require.NoError(t, err)
	return res, f
}

func assetsOfType(res collect.Result, typ string) []asset.Asset {
	var out []asset.Asset
	for _, a := range res.Assets {
		if a.Type == typ {
			out = append(out, a)
		}
	}
	return out
}

func orgOf(t *testing.T, res collect.Result) asset.Asset {
	t.Helper()
	orgs := assetsOfType(res, "github_org")
	require.Len(t, orgs, 1)
	require.True(t, strings.HasPrefix(orgs[0].ID, "github:https://") && strings.HasSuffix(orgs[0].ID, ":org:org"), orgs[0].ID)
	require.Equal(t, asset.ProviderGitHub, orgs[0].Provider)
	return orgs[0]
}

func completedTypes(res collect.Result) map[string]bool {
	out := map[string]bool{}
	for _, e := range res.CompletedEnumerations {
		for _, typ := range e.Types {
			out[typ] = true
		}
	}
	return out
}

var orgCheckIDs = []string{
	"github-org-2fa-not-required", "github-org-default-permission-write", "github-org-actions-allow-all",
	"github-org-default-token-write", "github-org-actions-can-approve-prs", "github-org-secret-broad-visibility", "github-org-secret-stale",
}

func orgChecks(t *testing.T, a asset.Asset) (fires, evaluable map[string]bool) {
	t.Helper()
	fires, evaluable = map[string]bool{}, map[string]bool{}
	for _, id := range orgCheckIDs {
		c, ok := checks.Default().ByID(id)
		require.True(t, ok, id)
		fires[id], evaluable[id] = c.Violates(a), c.Evaluable(a)
	}
	return fires, evaluable
}

func TestCollectOrg_FullPermissionsWritesEveryKeyAndTheChecksFire(t *testing.T) {
	res, f := collectOrg(t, allOrgPermissions, vulnerableOrg())
	org := orgOf(t, res)
	m := org.Metadata
	require.Equal(t, "false", m["two_factor_required"])
	require.Equal(t, "write", m["default_repo_permission"])
	require.Equal(t, "true", m["members_can_create_public_repos"])
	require.Equal(t, "false", m["members_can_fork_private_repos"])
	require.Equal(t, "all", m["actions_enabled_repositories"])
	require.Equal(t, "all", m["allowed_actions"])
	require.Equal(t, "false", m["sha_pinning_required"])
	require.Equal(t, "write", m["default_workflow_permissions"])
	require.Equal(t, "true", m["can_approve_prs"])
	require.Equal(t, "2", m["secrets_count"])
	require.Equal(t, "true", m["secrets_broad_visibility"])
	require.JSONEq(t, `["DEPLOY"]`, m["secrets_broad_visibility_names"])
	require.Equal(t, "true", m["secrets_stale"])
	require.JSONEq(t, `["DEPLOY"]`, m["secrets_stale_names"])
	require.Equal(t, "2020-01-01T00:00:00Z", m["oldest_secret_updated_at"])
	require.JSONEq(t, `[]`, m["missing_permissions"])
	require.JSONEq(t, `[]`, m["unread"])

	fires, evaluable := orgChecks(t, org)
	for _, id := range orgCheckIDs {
		require.True(t, fires[id], id)
		require.True(t, evaluable[id], id)
	}
	// One org, no secrets beyond one page and no tokens: five requests.
	require.Equal(t, 5, f.requests())
	completed := completedTypes(res)
	require.True(t, completed["github_org"])
	require.True(t, completed["github_pat"])
}

func TestCollectOrg_SafeSettingsAreWrittenAndDoNotFire(t *testing.T) {
	responses := map[string]orgResponse{
		"/orgs/org":                              fixed(200, `{"login":"org","two_factor_requirement_enabled":true,"default_repository_permission":"read","members_can_create_public_repositories":false}`),
		"/orgs/org/actions/permissions":          fixed(200, `{"enabled_repositories":"selected","allowed_actions":"selected"}`),
		"/orgs/org/actions/permissions/workflow": fixed(200, `{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}`),
		"/orgs/org/actions/secrets":              fixed(200, `{"total_count":2,"secrets":[{"name":"A","updated_at":"2999-01-01T00:00:00Z","visibility":"selected"},{"name":"B","updated_at":"2999-01-01T00:00:00Z","visibility":"private"}]}`),
		"/orgs/org/personal-access-tokens":       fixed(200, `[]`),
	}
	res, _ := collectOrg(t, allOrgPermissions, responses)
	org := orgOf(t, res)
	require.Equal(t, "true", org.Metadata["two_factor_required"])
	require.Equal(t, "false", org.Metadata["secrets_broad_visibility"])
	require.Equal(t, "false", org.Metadata["secrets_stale"])
	fires, evaluable := orgChecks(t, org)
	for _, id := range orgCheckIDs {
		require.False(t, fires[id], id)
		require.True(t, evaluable[id], "%s: a settled safe value may close its finding", id)
	}
}

func TestCollectOrg_WithoutPermissionsAsksNothingAndSaysWhatIsMissing(t *testing.T) {
	for name, permissions := range map[string]string{
		"no organization permissions": `{"metadata":"read","administration":"read"}`,
		"permissions omitted":         `null`,
		"admin is not accepted":       `{"organization_administration":"admin","organization_secrets":"none","organization_personal_access_tokens":""}`,
	} {
		t.Run(name, func(t *testing.T) {
			res, f := collectOrg(t, permissions, vulnerableOrg())
			require.Zero(t, f.requests(), "a permission the token does not report is not asked for")
			org := orgOf(t, res)
			require.JSONEq(t, `["organization_administration","organization_personal_access_tokens","organization_secrets"]`, org.Metadata["missing_permissions"])
			require.Len(t, org.Metadata, 2, "no setting key without its read")
			fires, evaluable := orgChecks(t, org)
			for _, id := range orgCheckIDs {
				require.False(t, fires[id], id)
				require.False(t, evaluable[id], "%s must not read an unread setting as clean", id)
			}
			require.Empty(t, assetsOfType(res, "github_pat"))
			require.True(t, completedTypes(res)["github_org"])
			require.False(t, completedTypes(res)["github_pat"], "no token listing, no claim that none exist")
		})
	}
}

func TestCollectOrg_EachPermissionGatesOnlyItsReads(t *testing.T) {
	for _, tc := range []struct {
		name        string
		permissions string
		paths       []string
		missing     string
	}{
		{"administration only", `{"organization_administration":"write"}`, []string{"/orgs/org", "/orgs/org/actions/permissions", "/orgs/org/actions/permissions/workflow"}, `["organization_personal_access_tokens","organization_secrets"]`},
		{"secrets only", `{"organization_secrets":"read"}`, []string{"/orgs/org/actions/secrets"}, `["organization_administration","organization_personal_access_tokens"]`},
		{"tokens only", `{"organization_personal_access_tokens":"read"}`, []string{"/orgs/org/personal-access-tokens"}, `["organization_administration","organization_secrets"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, f := collectOrg(t, tc.permissions, vulnerableOrg())
			require.Len(t, f.hits, len(tc.paths))
			for _, p := range tc.paths {
				require.Contains(t, f.hits, p)
			}
			require.JSONEq(t, tc.missing, orgOf(t, res).Metadata["missing_permissions"])
		})
	}
}

func TestCollectOrg_OwnerGatedFieldsLeftOutStayUnknown(t *testing.T) {
	for name, body := range map[string]string{
		"null two-factor":       `{"login":"org","two_factor_requirement_enabled":null,"default_repository_permission":null}`,
		"fields absent":         `{"login":"org"}`,
		"unknown permission":    `{"login":"org","default_repository_permission":"triage"}`,
		"another organization":  `{"login":"someone-else","two_factor_requirement_enabled":false,"default_repository_permission":"write"}`,
		"not an object":         `[]`,
		"two-factor wrong type": `{"login":"org","two_factor_requirement_enabled":"no"}`,
	} {
		t.Run(name, func(t *testing.T) {
			responses := vulnerableOrg()
			responses["/orgs/org"] = fixed(200, body)
			res, _ := collectOrg(t, allOrgPermissions, responses)
			m := orgOf(t, res).Metadata
			for _, k := range []string{"two_factor_required", "default_repo_permission", "members_can_create_public_repos"} {
				require.NotContains(t, m, k)
			}
			fires, evaluable := orgChecks(t, orgOf(t, res))
			for _, id := range []string{"github-org-2fa-not-required", "github-org-default-permission-write"} {
				require.False(t, fires[id], id)
				require.False(t, evaluable[id], id)
			}
			// The reads that did succeed are unaffected.
			require.Equal(t, "write", m["default_workflow_permissions"])
		})
	}
}

func TestCollectOrg_FailedReadsWriteNoKeyAndAreNamed(t *testing.T) {
	for _, tc := range []struct {
		path   string
		unread string
		keys   []string
	}{
		{"/orgs/org", "settings", []string{"two_factor_required", "default_repo_permission"}},
		{"/orgs/org/actions/permissions", "actions_permissions", []string{"allowed_actions", "actions_enabled_repositories"}},
		{"/orgs/org/actions/permissions/workflow", "workflow_permissions", []string{"default_workflow_permissions", "can_approve_prs"}},
		{"/orgs/org/actions/secrets", "secrets", []string{"secrets_count", "secrets_broad_visibility", "secrets_stale"}},
	} {
		for _, status := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError} {
			t.Run(fmt.Sprintf("%s %d", tc.path, status), func(t *testing.T) {
				responses := vulnerableOrg()
				responses[tc.path] = fixed(status, `{"message":"no"}`)
				res, _ := collectOrg(t, allOrgPermissions, responses)
				m := orgOf(t, res).Metadata
				require.JSONEq(t, `["`+tc.unread+`"]`, m["unread"])
				for _, k := range tc.keys {
					require.NotContains(t, m, k)
				}
			})
		}
	}
}

func TestCollectOrg_ActionsDisabledEverywhereLeavesThePolicyUnjudged(t *testing.T) {
	responses := vulnerableOrg()
	responses["/orgs/org/actions/permissions"] = fixed(200, `{"enabled_repositories":"none","allowed_actions":"all"}`)
	res, _ := collectOrg(t, allOrgPermissions, responses)
	org := orgOf(t, res)
	require.Equal(t, "none", org.Metadata["actions_enabled_repositories"])
	require.NotContains(t, org.Metadata, "allowed_actions")
	c, _ := checks.Default().ByID("github-org-actions-allow-all")
	require.False(t, c.Violates(org))
	require.False(t, c.Evaluable(org))
}

func secretsBody(total int, secrets ...string) orgResponse {
	return fixed(200, fmt.Sprintf(`{"total_count":%d,"secrets":[%s]}`, total, strings.Join(secrets, ",")))
}

func secretJSON(name, updated, visibility string) string {
	return fmt.Sprintf(`{"name":%q,"updated_at":%q,"visibility":%q}`, name, updated, visibility)
}

func TestCollectOrg_SecretJudgements(t *testing.T) {
	old := time.Now().AddDate(-2, 0, 0).UTC().Format(time.RFC3339)
	almost := time.Now().AddDate(0, 0, -300).UTC().Format(time.RFC3339)
	for _, tc := range []struct {
		name                string
		response            orgResponse
		broad, stale        string
		wantCount           string
		broadNames, staleNs string
	}{
		{"all and old", secretsBody(1, secretJSON("S", old, "all")), "true", "true", "1", `["S"]`, `["S"]`},
		{"selected and recent", secretsBody(1, secretJSON("S", almost, "selected")), "false", "false", "1", `[]`, `[]`},
		{"private visibility is not judged broad", secretsBody(1, secretJSON("S", almost, "private")), "false", "false", "1", `[]`, `[]`},
		{"no secrets", secretsBody(0), "false", "false", "0", `[]`, `[]`},
		{"unparseable time leaves stale unknown", secretsBody(1, secretJSON("S", "yesterday", "all")), "true", "", "1", `["S"]`, ""},
		{"unparseable time with a proven stale secret", secretsBody(2, secretJSON("S", "yesterday", "selected"), secretJSON("T", old, "selected")), "false", "true", "2", `[]`, `["T"]`},
		{"unknown visibility leaves broad unknown", secretsBody(1, secretJSON("S", old, "enterprise")), "", "true", "1", "", `["S"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := vulnerableOrg()
			responses["/orgs/org/actions/secrets"] = tc.response
			res, _ := collectOrg(t, allOrgPermissions, responses)
			m := orgOf(t, res).Metadata
			require.Equal(t, tc.wantCount, m["secrets_count"])
			for key, want := range map[string]string{"secrets_broad_visibility": tc.broad, "secrets_stale": tc.stale, "secrets_broad_visibility_names": tc.broadNames, "secrets_stale_names": tc.staleNs} {
				if want == "" {
					require.NotContains(t, m, key)
				} else if strings.HasPrefix(want, "[") {
					require.JSONEq(t, want, m[key], key)
				} else {
					require.Equal(t, want, m[key], key)
				}
			}
		})
	}
}

func TestCollectOrg_SecretListThatIsNotWholeWritesNothing(t *testing.T) {
	full := make([]string, perPage)
	for i := range full {
		full[i] = secretJSON(fmt.Sprintf("S%d", i), "2999-01-01T00:00:00Z", "selected")
	}
	page := func(r *http.Request) string { return r.URL.Query().Get("page") }
	for name, response := range map[string]orgResponse{
		"second page fails": func(r *http.Request) (int, string) {
			if page(r) == "1" {
				return 200, fmt.Sprintf(`{"total_count":150,"secrets":[%s]}`, strings.Join(full, ","))
			}
			return 500, `{}`
		},
		"total does not match": secretsBody(5, secretJSON("S", "2999-01-01T00:00:00Z", "selected")),
		"secrets omitted":      fixed(200, `{"total_count":0}`),
		"duplicate name":       secretsBody(2, secretJSON("S", "2999-01-01T00:00:00Z", "selected"), secretJSON("S", "2999-01-01T00:00:00Z", "selected")),
		"nameless secret":      secretsBody(1, secretJSON("", "2999-01-01T00:00:00Z", "selected")),
		"never a short page": func(*http.Request) (int, string) {
			return 200, fmt.Sprintf(`{"total_count":1000,"secrets":[%s]}`, strings.Join(full, ","))
		},
	} {
		t.Run(name, func(t *testing.T) {
			responses := vulnerableOrg()
			responses["/orgs/org/actions/secrets"] = response
			res, _ := collectOrg(t, allOrgPermissions, responses)
			m := orgOf(t, res).Metadata
			for _, k := range []string{"secrets_count", "secrets_broad_visibility", "secrets_stale", "oldest_secret_updated_at"} {
				require.NotContains(t, m, k)
			}
			require.JSONEq(t, `["secrets"]`, m["unread"])
		})
	}
}

func TestCollectOrg_SecretPagesAreBounded(t *testing.T) {
	full := make([]string, perPage)
	for i := range full {
		full[i] = secretJSON(fmt.Sprintf("S%d", i), "2999-01-01T00:00:00Z", "selected")
	}
	responses := vulnerableOrg()
	responses["/orgs/org/actions/secrets"] = func(r *http.Request) (int, string) {
		// Distinct names per page so only the ceiling stops the walk.
		page := r.URL.Query().Get("page")
		return 200, strings.ReplaceAll(fmt.Sprintf(`{"secrets":[%s]}`, strings.Join(full, ",")), `"S`, `"P`+page+`S`)
	}
	_, f := collectOrg(t, allOrgPermissions, responses)
	require.Equal(t, maxOrgSecretPages, f.hits["/orgs/org/actions/secrets"])
}

func TestCollectOrg_NoOrganizationOwnerMeansNoOrgAsset(t *testing.T) {
	srv := fakeGitHub(t, 3)
	res, err := newTestCollector(srv).Collect(context.Background(), validConfig(t))
	require.NoError(t, err)
	require.Empty(t, assetsOfType(res, "github_org"))
}

func TestOrganizations(t *testing.T) {
	repos := []repo{
		{FullName: "b/x", Owner: repoOwner{appAccount: appAccount{Login: "b", Type: "Organization"}}},
		{FullName: "a/x", Owner: repoOwner{appAccount: appAccount{Login: "a", Type: "Organization"}}},
		{FullName: "a/y", Owner: repoOwner{appAccount: appAccount{Login: "a", Type: "Organization"}}},
		{FullName: "me/z", Owner: repoOwner{appAccount: appAccount{Login: "me", Type: "User"}}},
		{FullName: "n/z"},
	}
	require.Equal(t, []string{"a", "b"}, organizations(repos))
}

func TestCanReadOrg(t *testing.T) {
	for level, want := range map[string]bool{"read": true, "write": true, "admin": false, "": false, "none": false} {
		require.Equal(t, want, canReadOrg(map[string]string{permOrgSecrets: level}, permOrgSecrets), level)
	}
	require.False(t, canReadOrg(nil, permOrgSecrets))
}

func TestCollectOrg_PartialRepositoryListClaimsNoCompleteness(t *testing.T) {
	f := &orgFake{responses: vulnerableOrg(), partialRepos: true}
	srv := f.serve(t, allOrgPermissions, perPage)
	res, err := newTestCollector(srv).Collect(context.Background(), validConfig(t))
	require.NoError(t, err)
	require.True(t, res.Partial)
	require.Len(t, assetsOfType(res, "github_org"), 1, "what was read is still written")
	completed := completedTypes(res)
	require.False(t, completed["github_org"], "an org missing from a partial repository list is not gone")
	require.False(t, completed["github_pat"])
}

func TestAssetIDsCarryTheBaseURL(t *testing.T) {
	require.NotEqual(t, orgAssetID("https://api.github.com", "acme"), orgAssetID("https://ghes.example/api/v3", "acme"))
	require.NotEqual(t, patAssetID("https://api.github.com", "acme", 1), patAssetID("https://ghes.example/api/v3", "acme", 1))
	require.Equal(t, "github:https://api.github.com:org:acme", orgAssetID("https://api.github.com/", "acme"))
	require.Equal(t, "github:https://api.github.com:pat:acme:1", patAssetID("https://api.github.com", "acme", 1))
}

func TestCollectOrg_AllowedActionsNeedsKnownEnabledRepositories(t *testing.T) {
	responses := vulnerableOrg()
	responses["/orgs/org/actions/permissions"] = fixed(200, `{"allowed_actions":"all"}`)
	res, _ := collectOrg(t, allOrgPermissions, responses)
	require.NotContains(t, orgOf(t, res).Metadata, "allowed_actions")
}
