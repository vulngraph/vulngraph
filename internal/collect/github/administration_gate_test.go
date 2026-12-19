package github

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/checks"
)

// permissionsFake serves an installation whose token carries the given
// permissions and a GraphQL endpoint that answers every repository with no
// classic rule and no rules: the answer a token that cannot read protection may
// silently get.
func permissionsFake(t *testing.T, permissions string, repos int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	f := &reviewFake{refs: map[string]any{}}
	for i := range repos {
		f.refs["org/repo"+strconv.Itoa(i)] = ref(nil, nil, false)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"token":"ghs_installation_token","permissions":%s}`, permissions)
	})
	mux.HandleFunc("GET /installation/repositories", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"repositories":[`)
		if r.URL.Query().Get("page") == "1" || r.URL.Query().Get("page") == "" {
			for i := range repos {
				if i > 0 {
					fmt.Fprint(w, ",")
				}
				fmt.Fprintf(w, `{"name":"repo%d","full_name":"org/repo%d","html_url":"https://gh/org/repo%d","visibility":"private","archived":false,"language":"Go","default_branch":"main"}`, i, i, i)
			}
		}
		fmt.Fprint(w, `]}`)
	})
	var protectionQueries atomic.Int32
	serve := f.handler(t)
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		if strings.Contains(string(body), "branchProtectionRule") {
			protectionQueries.Add(1)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		serve(w, r)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv, &protectionQueries
}

var branchRuleKeys = []string{
	"branch_protection", "ruleset_coverage", "ruleset_rule_types", "ruleset_bypass_actors", "review_missing", "review_admins_exempt",
	"review_stale_kept", "force_push_allowed", "status_checks_missing", "ruleset_bypass_present",
}

var branchPostureChecks = []string{
	"github-no-branch-protection", "github-repo-no-required-review", "github-repo-admins-bypass-review",
	"github-repo-stale-reviews-not-dismissed", "github-repo-force-push-allowed", "github-repo-no-required-status-checks",
	"github-repo-ruleset-bypass-actors",
}

func TestCollect_WithoutAdministrationReadBranchPostureIsUnknown(t *testing.T) {
	for name, permissions := range map[string]string{
		"no administration":   `{"metadata":"read","contents":"read"}`,
		"permissions omitted": `null`,
	} {
		t.Run(name, func(t *testing.T) {
			srv, graphql := permissionsFake(t, permissions, 3)
			c := newTestCollector(srv)
			res, err := c.Collect(context.Background(), validConfig(t))
			require.NoError(t, err)

			require.Zero(t, graphql.Load(), "a token that cannot read protection is not asked to")
			repos := 0
			for _, a := range res.Assets {
				if a.Type != "github_repo" {
					continue
				}
				repos++
				for _, k := range branchRuleKeys {
					require.NotContains(t, a.Metadata, k)
				}
				require.Equal(t, "unknown", a.Metadata["review_required"])
				for _, id := range branchPostureChecks {
					check, ok := checks.Default().ByID(id)
					require.True(t, ok)
					require.Falsef(t, check.Violates(a), "%s must not fire on unread rules", id)
					require.Falsef(t, check.Evaluable(a), "%s must not read unread rules as clean", id)
				}
			}
			require.Equal(t, 3, repos)
		})
	}
}

func TestCollect_WithAdministrationReadAsksForBranchPosture(t *testing.T) {
	srv, graphql := permissionsFake(t, `{"metadata":"read","administration":"read"}`, 2)
	c := newTestCollector(srv)
	res, err := c.Collect(context.Background(), validConfig(t))
	require.NoError(t, err)
	require.Positive(t, graphql.Load())
	for _, a := range res.Assets {
		if a.Type == "github_repo" {
			require.Equal(t, "disabled", a.Metadata["branch_protection"])
			require.Equal(t, "observed", a.Metadata["ruleset_coverage"])
		}
	}
}

func TestCanReadBranchRules(t *testing.T) {
	for level, want := range map[string]bool{"read": true, "write": true, "admin": false, "": false, "none": false} {
		require.Equal(t, want, canReadBranchRules(map[string]string{"administration": level}), level)
	}
	require.False(t, canReadBranchRules(nil))
}
