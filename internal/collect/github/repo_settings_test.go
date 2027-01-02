package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
)

var settingsKeys = []string{
	"secret_scanning", "secret_scanning_push_protection", "dependabot_alerts", "has_security_policy", "deploy_keys_write", "allow_forking",
}

// settingsFake serves an installation of repos whose GraphQL settings and
// security_and_analysis answers are scripted per repo. Any other GraphQL query
// is answered with no default branch, so the branch reads observe nothing.
type settingsFake struct {
	permissions string
	repos       []string          // full names; the suffix "!" marks the repo archived
	forking     map[string]string // full name -> allow_forking JSON literal ("" omits the field)
	forks       map[string]bool
	graphql     map[string]any    // full name -> repository value (nil = null)
	graphErrors map[string][]any  // full name -> error paths (alias is added)
	rest        map[string]string // full name -> response body of GET /repos/{full}
	restStatus  map[string]int

	settingsQueries atomic.Int32
	restCalls       atomic.Int32
	inFlight, peak  atomic.Int32
	pause           time.Duration
	rejectSettings  bool
}

func (f *settingsFake) server(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"token":"ghs_installation_token","permissions":%s}`, f.permissions)
	})
	mux.HandleFunc("GET /installation/repositories", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if p := r.URL.Query().Get("page"); p != "" && p != "1" {
			fmt.Fprint(w, `{"repositories":[]}`)
			return
		}
		var parts []string
		for _, full := range f.repos {
			archived := strings.HasSuffix(full, "!")
			name := strings.TrimSuffix(full, "!")
			forking := ""
			if v := f.forking[name]; v != "" {
				forking = `,"allow_forking":` + v
			}
			if f.forks[name] {
				forking += `,"fork":true`
			}
			parts = append(parts, fmt.Sprintf(`{"name":%q,"full_name":%q,"html_url":"https://gh/%s","visibility":"private","archived":%t,"language":"Go","default_branch":"main"%s}`,
				strings.TrimPrefix(name, "org/"), name, name, archived, forking))
		}
		fmt.Fprintf(w, `{"repositories":[%s]}`, strings.Join(parts, ","))
	})
	mux.HandleFunc("GET /repos/{owner}/{repo}", func(w http.ResponseWriter, r *http.Request) {
		full := r.PathValue("owner") + "/" + r.PathValue("repo")
		f.restCalls.Add(1)
		now := f.inFlight.Add(1)
		defer f.inFlight.Add(-1)
		for {
			peak := f.peak.Load()
			if now <= peak || f.peak.CompareAndSwap(peak, now) {
				break
			}
		}
		time.Sleep(f.pause)
		if status := f.restStatus[full]; status != 0 {
			w.WriteHeader(status)
			return
		}
		body, ok := f.rest[full]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	})
	mux.HandleFunc("GET /repos/", http.NotFound)
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Query string `json:"query"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&in))
		w.Header().Set("Content-Type", "application/json")
		settings := strings.Contains(in.Query, "hasVulnerabilityAlertsEnabled")
		if settings {
			f.settingsQueries.Add(1)
			if f.rejectSettings {
				fmt.Fprint(w, `{"data":null,"errors":[{"message":"rejected"}]}`)
				return
			}
		}
		data := map[string]any{}
		var errs []map[string]any
		for _, m := range bpQueryRe.FindAllStringSubmatch(in.Query, -1) {
			alias, full := m[1], m[2]+"/"+m[3]
			if !settings {
				data[alias] = map[string]any{"defaultBranchRef": nil}
				continue
			}
			data[alias] = f.graphql[full]
			if path, ok := f.graphErrors[full]; ok {
				errs = append(errs, map[string]any{"type": "FORBIDDEN", "path": append([]any{alias}, path...)})
			}
		}
		out := map[string]any{"data": data}
		if len(errs) > 0 {
			out["errors"] = errs
		}
		require.NoError(t, json.NewEncoder(w).Encode(out))
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func (f *settingsFake) collect(t *testing.T, cfg map[string]string) map[string]map[string]string {
	t.Helper()
	srv := f.server(t)
	c := newTestCollector(srv)
	res, err := c.Collect(context.Background(), cfg)
	require.NoError(t, err)
	return repoMetadata(res)
}

func assetFor(id string, meta map[string]string) asset.Asset {
	return asset.Asset{ID: id, Type: "github_repo", Provider: asset.ProviderGitHub, Metadata: meta}
}

func repoMetadata(res collect.Result) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, a := range res.Assets {
		if a.Type == "github_repo" {
			out[a.ID] = a.Metadata
		}
	}
	return out
}

func deployKeys(more bool, readOnly ...any) map[string]any {
	nodes := make([]any, 0, len(readOnly))
	for _, ro := range readOnly {
		nodes = append(nodes, map[string]any{"readOnly": ro})
	}
	return map[string]any{"totalCount": len(nodes), "pageInfo": map[string]any{"hasNextPage": more}, "nodes": nodes}
}

func settingsRepoValue(alerts, policy any, keys any) map[string]any {
	return map[string]any{"hasVulnerabilityAlertsEnabled": alerts, "isSecurityPolicyEnabled": policy, "deployKeys": keys}
}

func saBody(secret, push string) string {
	status := func(s string) string {
		if s == "" {
			return "null"
		}
		return fmt.Sprintf(`{"status":%q}`, s)
	}
	return fmt.Sprintf(`{"security_and_analysis":{"secret_scanning":%s,"secret_scanning_push_protection":%s}}`, status(secret), status(push))
}

func TestCollect_RepoSettingsAreWrittenOnlyWhenRead(t *testing.T) {
	f := &settingsFake{
		permissions: `{"metadata":"read","administration":"read"}`,
		repos: []string{"org/gap", "org/clean", "org/nulls", "org/refused", "org/field-refused", "org/cut", "org/blind", "org/rest-403",
			"org/rest-no-block", "org/rest-odd", "org/rest-half", "org/old!"},
		forking: map[string]string{"org/gap": "true", "org/clean": "false"},
		graphql: map[string]any{
			"org/gap":           settingsRepoValue(false, false, deployKeys(false, true, false, false)),
			"org/clean":         settingsRepoValue(true, true, deployKeys(false, true, true)),
			"org/nulls":         settingsRepoValue(nil, nil, nil),
			"org/refused":       nil,
			"org/field-refused": settingsRepoValue(true, true, nil),
			"org/cut":           settingsRepoValue(true, true, deployKeys(true, true)),
			"org/blind":         settingsRepoValue(true, true, deployKeys(false, true, nil)),
			"org/rest-403":      settingsRepoValue(true, true, deployKeys(false)),
		},
		graphErrors: map[string][]any{"org/refused": nil, "org/field-refused": {"deployKeys"}},
		rest: map[string]string{
			"org/gap": saBody("disabled", "disabled"), "org/clean": saBody("enabled", "enabled"),
			"org/rest-no-block": `{"name":"x"}`, "org/rest-odd": saBody("unavailable", "not_set"), "org/rest-half": saBody("enabled", ""),
		},
		restStatus: map[string]int{"org/rest-403": http.StatusForbidden},
	}
	got := f.collect(t, validConfig(t))

	for name, want := range map[string]map[string]string{
		"org/gap": {
			"secret_scanning": "disabled", "secret_scanning_push_protection": "disabled", "dependabot_alerts": "disabled",
			"has_security_policy": "false", "deploy_keys_write": "2", "allow_forking": "true",
		},
		"org/clean": {
			"secret_scanning": "enabled", "secret_scanning_push_protection": "enabled", "dependabot_alerts": "enabled",
			"has_security_policy": "true", "deploy_keys_write": "0", "allow_forking": "false",
		},
		"org/nulls":         {},
		"org/refused":       {},
		"org/field-refused": {"dependabot_alerts": "enabled", "has_security_policy": "true"},
		"org/cut":           {"dependabot_alerts": "enabled", "has_security_policy": "true"},
		"org/blind":         {"dependabot_alerts": "enabled", "has_security_policy": "true"},
		"org/rest-403":      {"dependabot_alerts": "enabled", "has_security_policy": "true", "deploy_keys_write": "0"},
		"org/rest-no-block": {},
		"org/rest-odd":      {},
		"org/rest-half":     {"secret_scanning": "enabled"},
		"org/old":           {},
	} {
		meta, ok := got[name]
		require.Truef(t, ok, "%s", name)
		for _, k := range settingsKeys {
			if v, wanted := want[k]; wanted {
				require.Equalf(t, v, meta[k], "%s %s", name, k)
			} else {
				require.NotContainsf(t, meta, k, "%s %s must be unobserved", name, k)
			}
		}
	}
}

func TestCollect_RepoSettingsChecksNeverFireOnUnobserved(t *testing.T) {
	f := &settingsFake{
		permissions: `{"metadata":"read","administration":"read"}`,
		repos:       []string{"org/gap", "org/unread"},
		graphql: map[string]any{
			"org/gap": settingsRepoValue(false, false, deployKeys(false, false)),
		},
		rest: map[string]string{"org/gap": saBody("disabled", "disabled")},
	}
	got := f.collect(t, validConfig(t))
	ids := []string{
		"github-repo-no-secret-scanning", "github-repo-no-push-protection", "github-repo-no-dependabot-alerts",
		"github-repo-write-deploy-key", "github-repo-no-security-policy",
	}
	for _, id := range ids {
		check, ok := checks.Default().ByID(id)
		require.True(t, ok)
		for name, meta := range got {
			a := assetFor(name, meta)
			if name == "org/gap" {
				require.Truef(t, check.Violates(a), "%s should fire on %s", id, name)
				continue
			}
			require.Falsef(t, check.Violates(a), "%s fired on %s with unread settings", id, name)
			require.Falsef(t, check.Evaluable(a), "%s must not close a finding on %s with unread settings", id, name)
		}
	}
}

func TestCollect_RepoSettingsBatchRejectedLeavesKeysOut(t *testing.T) {
	f := &settingsFake{
		permissions:    `{"metadata":"read","administration":"read"}`,
		repos:          []string{"org/a", "org/b"},
		forking:        map[string]string{"org/a": "true"},
		rejectSettings: true,
		rest:           map[string]string{"org/a": saBody("disabled", "enabled")},
	}
	got := f.collect(t, validConfig(t))
	for _, name := range []string{"org/a", "org/b"} {
		for _, k := range []string{"dependabot_alerts", "has_security_policy", "deploy_keys_write"} {
			require.NotContains(t, got[name], k)
		}
	}
	require.Equal(t, "disabled", got["org/a"]["secret_scanning"], "the REST read is independent of the GraphQL batch")
	require.Equal(t, "true", got["org/a"]["allow_forking"])
}

func TestCollect_RepoSettingsNeedAdministrationRead(t *testing.T) {
	for name, permissions := range map[string]string{
		"no administration":   `{"metadata":"read","contents":"read"}`,
		"permissions omitted": `null`,
	} {
		t.Run(name, func(t *testing.T) {
			f := &settingsFake{
				permissions: permissions,
				repos:       []string{"org/a", "org/b"},
				forking:     map[string]string{"org/a": "true"},
				graphql:     map[string]any{"org/a": settingsRepoValue(false, false, deployKeys(false, false))},
				rest:        map[string]string{"org/a": saBody("disabled", "disabled")},
			}
			got := f.collect(t, validConfig(t))
			require.Zero(t, f.settingsQueries.Load(), "a token without administration is not asked")
			require.Zero(t, f.restCalls.Load(), "no per-repo request without administration")
			for _, meta := range got {
				for _, k := range settingsKeys[:5] {
					require.NotContains(t, meta, k)
				}
			}
			require.Equal(t, "true", got["org/a"]["allow_forking"], "the listing needs no permission beyond the one it already has")
		})
	}
}

func TestCollect_RepoSettingsRESTCanBeLeftOff(t *testing.T) {
	f := &settingsFake{
		permissions: `{"metadata":"read","administration":"read"}`,
		repos:       []string{"org/a"},
		graphql:     map[string]any{"org/a": settingsRepoValue(false, true, deployKeys(false))},
		rest:        map[string]string{"org/a": saBody("disabled", "disabled")},
	}
	cfg := validConfig(t)
	cfg["repo_security_settings"] = "off"
	got := f.collect(t, cfg)
	require.Zero(t, f.restCalls.Load())
	require.Positive(t, f.settingsQueries.Load())
	require.Equal(t, "disabled", got["org/a"]["dependabot_alerts"])
	require.NotContains(t, got["org/a"], "secret_scanning")
	require.NotContains(t, got["org/a"], "secret_scanning_push_protection")
}

func TestCollect_RepoSettingsRESTIsBoundedAndSkipsArchived(t *testing.T) {
	f := &settingsFake{permissions: `{"metadata":"read","administration":"read"}`, pause: 20 * time.Millisecond, rest: map[string]string{}}
	for i := range 40 {
		name := fmt.Sprintf("org/r%d", i)
		f.repos = append(f.repos, name)
		f.rest[name] = saBody("enabled", "enabled")
	}
	f.repos = append(f.repos, "org/archived!")
	f.rest["org/archived"] = saBody("disabled", "disabled")
	got := f.collect(t, validConfig(t))
	require.EqualValues(t, 40, f.restCalls.Load(), "one request per live repo, none for an archived one")
	require.LessOrEqual(t, int(f.peak.Load()), securitySettingsConcurrency)
	require.Equal(t, "enabled", got["org/r7"]["secret_scanning"])
	require.NotContains(t, got["org/archived"], "secret_scanning")
}

func TestWriteDeployKeys(t *testing.T) {
	withTotal := func(total any, nodes any) map[string]any {
		return map[string]any{"totalCount": total, "pageInfo": map[string]any{"hasNextPage": false}, "nodes": nodes}
	}
	for _, tc := range []struct {
		name    string
		keys    map[string]any
		refused bool
		want    int
		ok      bool
	}{
		{"none", deployKeys(false), false, 0, true},
		{"all read-only", deployKeys(false, true, true), false, 0, true},
		{"mixed", deployKeys(false, true, false, false), false, 2, true},
		{"cut short with a write key seen", deployKeys(true, false), false, 1, true},
		{"cut short, nothing seen", deployKeys(true), false, 0, false},
		{"access not returned", deployKeys(false, true, nil), false, 0, false},
		{"connection null", nil, false, 0, false},
		{"refused", deployKeys(false, false), true, 0, false},
		{"nodes null", withTotal(0, nil), false, 0, false},
		{"nodes absent", map[string]any{"totalCount": 0, "pageInfo": map[string]any{"hasNextPage": false}}, false, 0, false},
		{"total absent", map[string]any{"pageInfo": map[string]any{"hasNextPage": false}, "nodes": []any{}}, false, 0, false},
		{"total larger than nodes", withTotal(3, []any{map[string]any{"readOnly": false}}), false, 1, true},
		{"total smaller than nodes", withTotal(0, []any{map[string]any{"readOnly": false}}), false, 1, true},
		{"real empty list", withTotal(0, []any{}), false, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(settingsRepoValue(true, true, tc.keys))
			require.NoError(t, err)
			var d settingsRepo
			require.NoError(t, json.Unmarshal(raw, &d))
			n, ok := writeDeployKeys(&d, tc.refused)
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.want, n)
		})
	}
}

func TestRepoSettingsOff(t *testing.T) {
	for value, want := range map[string]bool{
		"off": true, "OFF": true, " Off ": true, "on": false, "": false, "false": false, "disabled": false, "0": false, "offf": false,
	} {
		require.Equal(t, want, repoSettingsOff(map[string]string{"repo_security_settings": value}), "%q", value)
	}
	require.False(t, repoSettingsOff(nil))
}

func TestCollectSecurityAnalysis_CountsUnsettledRepos(t *testing.T) {
	f := &settingsFake{
		permissions: `{"metadata":"read","administration":"read"}`,
		repos:       []string{"org/ok", "org/forbidden", "org/missing", "org/no-block", "org/bad-json", "org/gone"},
		rest: map[string]string{
			"org/ok": saBody("enabled", "enabled"), "org/no-block": `{"name":"x"}`, "org/bad-json": `{`, "org/forbidden": saBody("enabled", "enabled"),
		},
		restStatus: map[string]int{"org/forbidden": http.StatusForbidden, "org/gone": http.StatusNotFound},
	}
	srv := f.server(t)
	c := newTestCollector(srv)
	var targets []repo
	for _, full := range f.repos {
		targets = append(targets, repo{FullName: full})
	}
	out, stats := c.collectSecurityAnalysis(context.Background(), srv.URL, "ghs_installation_token", targets)
	require.Equal(t, map[string]map[string]string{"org/ok": {"secret_scanning": "enabled", "secret_scanning_push_protection": "enabled"}}, out)
	require.Equal(t, securityReadStats{Unread: 4, NoBlock: 1}, stats)
}

// GitHub Code Security is read from security_and_analysis: code_security, or
// the older advanced_security umbrella where that is all GitHub reports.
func TestCollectSecurityAnalysis_ReadsCodeSecurity(t *testing.T) {
	f := &settingsFake{
		permissions: `{"metadata":"read","administration":"read"}`,
		repos:       []string{"org/split", "org/umbrella", "org/neither"},
		rest: map[string]string{
			"org/split":    `{"security_and_analysis":{"code_security":{"status":"disabled"},"advanced_security":{"status":"enabled"}}}`,
			"org/umbrella": `{"security_and_analysis":{"advanced_security":{"status":"disabled"}}}`,
			"org/neither":  `{"security_and_analysis":{"secret_scanning":{"status":"enabled"}}}`,
		},
	}
	srv := f.server(t)
	c := newTestCollector(srv)
	targets := []repo{{FullName: "org/split"}, {FullName: "org/umbrella"}, {FullName: "org/neither"}}
	out, _ := c.collectSecurityAnalysis(context.Background(), srv.URL, "ghs_installation_token", targets)
	require.Equal(t, settingDisabled, out["org/split"][metaCodeSecurity], "code_security wins over the umbrella")
	require.Equal(t, settingDisabled, out["org/umbrella"][metaCodeSecurity])
	require.NotContains(t, out["org/neither"], metaCodeSecurity, "unreported is unknown, never disabled")
}

func TestCollectRecordsForkOnRepo(t *testing.T) {
	f := &settingsFake{permissions: `{"metadata":"read","administration":"read"}`, repos: []string{"org/fork", "org/ordinary"}, forks: map[string]bool{"org/fork": true}}
	meta := f.collect(t, validConfig(t))
	require.Equal(t, "true", meta["org/fork"]["is_fork"])
	require.Equal(t, "false", meta["org/ordinary"]["is_fork"])
}
