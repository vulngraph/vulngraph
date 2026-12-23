package osv

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/testutil/collectbench"
)

func TestResponseContractOSVNullBatchEntryIsNotClean(t *testing.T) {
	for _, entry := range []string{`{}`, `null`} {
		t.Run(entry, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"results":[` + entry + `]}`))
			}))
			defer srv.Close()
			pkg := Package{Ecosystem: "npm", Name: "fixture", Version: "1.0.0"}
			_, incomplete, err := newTestClient(srv).Query(t.Context(), []Package{pkg})
			if entry == `{}` {
				require.NoError(t, err)
				require.Empty(t, incomplete)
			} else {
				require.True(t, err != nil || incomplete[pkg], "a null result slot is not an observed empty advisory list")
			}
		})
	}
}

func TestResponseContractOSVHydrationCannotTurnListedAdvisoryIntoClean(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		good       bool
	}{
		{"observed", `{"id":"OSV-A","affected":[{"package":{"ecosystem":"Red Hat:enterprise_linux:9::baseos","name":"openssl"},"versions":["1.0"]}]}`, true},
		{"null", `null`, false},
		{"missing_identity", `{}`, false},
		{"wrong_identity", `{"id":"OTHER","affected":[]}`, false},
		{"missing_affected", `{"id":"OSV-A"}`, false},
		{"empty_affected", `{"id":"OSV-A","affected":[]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/v1/querybatch" {
					_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"OSV-A"}]}]}`))
				} else {
					_, _ = w.Write([]byte(tc.body))
				}
			}))
			defer srv.Close()
			pkg := Package{Ecosystem: "Red Hat:9", Name: "openssl", Version: "1.0"}
			found, incomplete, err := newTestClient(srv).Query(t.Context(), []Package{pkg})
			if tc.good {
				require.NoError(t, err)
				require.Empty(t, incomplete)
				require.Len(t, found[pkg], 1)
			} else {
				require.True(t, err != nil || incomplete[pkg], "a listed advisory was not validly hydrated")
			}
		})
	}
}

func TestResponseContractMalFeedTransientFailureMustRemainRetryable(t *testing.T) {
	for _, mode := range []string{"commit_files", "raw_record", "null_commits", "missing_commit_identity", "missing_files", "commit_page_cap", "file_page_cap"} {
		t.Run(mode, func(t *testing.T) {
			path := "osv/malicious/npm/keyv/MAL-2026-11524.json"
			gh := &fakeGitHub{
				commits: map[string]commitFixture{
					"old":  {Date: t0},
					"next": {Date: t0.Add(time.Hour), Files: []compareFileFixture{{Filename: path, Status: "added"}}},
				},
				raw: map[string]string{path: keyvMalRecord},
			}
			c := newTestMalFeedClient(t, gh.server(t))
			transport := c.client.Transport
			healthy := false
			c.client.Transport = collectbench.Transport(func(req *http.Request) (*http.Response, error) {
				if !healthy && strings.HasSuffix(req.URL.Path, "/commits") {
					switch mode {
					case "null_commits":
						return collectbench.Response(req, `null`), nil
					case "missing_commit_identity":
						return collectbench.Response(req, `[{}]`), nil
					case "commit_page_cap":
						rows := make([]string, malFeedListingPerPage)
						for i := range rows {
							rows[i] = fmt.Sprintf(`{"sha":"page-%s-commit-%d"}`, req.URL.Query().Get("page"), i)
						}
						return collectbench.Response(req, "["+strings.Join(rows, ",")+"]"), nil
					}
				}
				if !healthy && strings.HasSuffix(req.URL.Path, "/commits/next") {
					switch mode {
					case "missing_files":
						return collectbench.Response(req, `{}`), nil
					case "file_page_cap":
						resp := collectbench.Response(req, `{"files":[]}`)
						resp.Header.Set("Link", "<"+req.URL.String()+">; rel=\"next\"")
						return resp, nil
					}
				}
				fail := mode == "commit_files" && strings.HasSuffix(req.URL.Path, "/commits/next") ||
					mode == "raw_record" && req.URL.Host == "raw.githubusercontent.com"
				if fail && !healthy {
					resp := collectbench.Response(req, `{"message":"temporarily unavailable"}`)
					resp.StatusCode = http.StatusServiceUnavailable
					return resp, nil
				}
				return transport.RoundTrip(req)
			})
			_, watermark, _, err := c.FetchSince(t.Context(), "old")
			assert.True(t, err != nil || watermark == "old", "watermark must not advance past a transiently unread commit or advisory")
			if err != nil || watermark == "" {
				watermark = "old"
			}
			healthy = true
			recovered, _, _, err := c.FetchSince(t.Context(), watermark)
			require.NoError(t, err)
			require.Len(t, recovered, 1, "the next successful run must recover the skipped advisory")
		})
	}
}

func TestResponseContractOSVWithdrawalIsObservedAbsence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/v1/querybatch" {
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"OSV-A"}]}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"OSV-A","withdrawn":"2026-11-29T00:00:00Z"}`))
	}))
	defer srv.Close()
	pkg := Package{Ecosystem: "Red Hat:9", Name: "openssl", Version: "1.0"}
	found, incomplete, err := newTestClient(srv).Query(t.Context(), []Package{pkg})
	require.NoError(t, err)
	require.Empty(t, found)
	require.Empty(t, incomplete)
}
