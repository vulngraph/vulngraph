package github

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// ghasAPI serves the org and per-repo alert listings of org/repo0 and
// org/repo1 with one answer for every listing, counting the per-repo requests.
func ghasAPI(t *testing.T, status int, body, permissions string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var repoCalls atomic.Int32
	mux := http.NewServeMux()
	answer := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if permissions != "" {
			w.Header().Set("X-Accepted-GitHub-Permissions", permissions)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
	mux.HandleFunc("GET /orgs/", answer)
	mux.HandleFunc("GET /repos/", func(w http.ResponseWriter, r *http.Request) {
		repoCalls.Add(1)
		answer(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &repoCalls
}

const permissionDenied = `{"message":"Resource not accessible by integration","documentation_url":"https://docs.github.com/rest"}`

// An App without the alerts permission is told so by every listing. That says
// nothing about whether the repositories have alerts, so the sweep is partial
// with the missing permission named — not "GHAS unlicensed", which reads as
// "nothing to find".
func TestCollectGHAS_MissingAppPermissionIsUnknownAndNamed(t *testing.T) {
	srv, _ := ghasAPI(t, http.StatusForbidden, permissionDenied, "security_events=read")
	c := newTestCollector(srv)

	fs, closed, reasons := c.collectGHAS(t.Context(), srv.URL, "tok-permission-gap", ghasTestRepos())

	require.Empty(t, fs)
	require.Empty(t, closed)
	require.Equal(t, []string{
		"GitHub App lacks Code scanning alerts: read: code scanning alerts are unknown on 2 repositories",
		"GitHub App lacks Secret scanning alerts: read: secret scanning alerts are unknown on 3 repositories",
	}, reasons, "code scanning skips the archived repo, secret scanning does not")
	for _, reason := range reasons {
		require.NotContains(t, strings.ToLower(reason), "licen")
	}
}

// A permission is the installation's, so once a repo is refused the rest are not
// asked: each would be refused the same way, from a budget the sweep needs.
func TestCollectGHAS_RefusedPermissionIsNotAskedForTheRestOfTheOrg(t *testing.T) {
	srv, repoCalls := ghasAPI(t, http.StatusForbidden, permissionDenied, "security_events=read")
	repos := make([]repo, 40)
	for i := range repos {
		repos[i] = repo{Name: fmt.Sprintf("r%02d", i), FullName: fmt.Sprintf("org/r%02d", i), DefaultBranch: "main"}
	}

	_, _, reasons := newTestCollector(srv).collectGHAS(t.Context(), srv.URL, "tok-permission-fleet", repos)

	require.Equal(t, []string{
		"GitHub App lacks Code scanning alerts: read: code scanning alerts are unknown on 40 repositories",
		"GitHub App lacks Secret scanning alerts: read: secret scanning alerts are unknown on 40 repositories",
	}, reasons, "every repo is counted unknown, asked or not")
	require.LessOrEqual(t, int(repoCalls.Load()), 2*ghasConcurrency)
}

func TestCollectGHAS_AnswersThatMeanNoAlertsAreNotPartial(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"feature not enabled", http.StatusNotFound, `{"message":"Not Found"}`},
		{"advanced security not licensed", http.StatusForbidden, `{"message":"Advanced Security must be enabled for this repository to use code scanning."}`},
		{"secret scanning disabled", http.StatusForbidden, `{"message":"Secret scanning is disabled on this repository."}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := ghasAPI(t, tt.status, tt.body, "")
			_, _, reasons := newTestCollector(srv).collectGHAS(t.Context(), srv.URL, "tok-not-partial-"+tt.name, ghasTestRepos())
			require.Empty(t, reasons)
		})
	}
}

func TestCollectGHAS_UnexplainedAnswersAreFailedReads(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		body        string
		permissions string
	}{
		{"403 nothing explains", http.StatusForbidden, `{"message":"Forbidden"}`, ""},
		{"403 Forbidden with a permissions header", http.StatusForbidden, `{"message":"Forbidden"}`, "security_events=read"},
		{"403 repository access disabled", http.StatusForbidden, `{"message":"Repository access has been disabled."}`, ""},
		{"unexpected status", http.StatusTeapot, `{}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := ghasAPI(t, tt.status, tt.body, tt.permissions)
			c := newTestCollector(srv)
			_, _, reasons := c.collectGHAS(t.Context(), srv.URL, "tok-unexplained-"+tt.name, ghasTestRepos())
			require.NotEmpty(t, reasons, "an unexplained answer must not read as clean")
			require.Contains(t, strings.Join(reasons, ";"), "failed")
		})
	}
}

func TestCollectGHAS_PermissionAnswerCarriesThroughDoJSON(t *testing.T) {
	srv, _ := ghasAPI(t, http.StatusForbidden, permissionDenied, "")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/orgs/org/code-scanning/alerts", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer tok-do-json")

	err = newTestCollector(srv).doJSON(req, http.StatusOK, &[]orgCodeScanAlert{})

	require.Equal(t, skipPermission, classifyGHASErr(err))
}

func TestPeekBodyLeavesTheBodyReadable(t *testing.T) {
	resp := &http.Response{Body: io.NopCloser(strings.NewReader(`{"message":"You have exceeded a secondary rate limit"}`))}
	require.True(t, saysSecondaryLimit(resp))
	rest, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(rest), "secondary rate limit", "a body that was peeked is still whole")
	require.Equal(t, "Resource not accessible by integration", errorMessage(permissionDenied))
	require.Equal(t, "plain text", errorMessage(" plain text\n"))
}
