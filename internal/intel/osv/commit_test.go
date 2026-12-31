package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQueryCommits(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	var reads atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []map[string]string `json:"queries"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		require.Len(t, body.Queries, 1)
		require.Equal(t, sha, body.Queries[0]["commit"])
		require.NotContains(t, body.Queries[0], "package")
		if body.Queries[0]["page_token"] == "" {
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"TEST-1"},{"id":"TEST-2"}],"next_page_token":"next"}]}`)
		} else {
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"TEST-1"},{"id":"TEST-3"}]}]}`)
		}
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		switch r.PathValue("id") {
		case "TEST-2":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "TEST-3":
			fmt.Fprint(w, `{"id":"TEST-3","withdrawn":"2026-01-01T00:00:00Z"}`)
		default:
			fmt.Fprint(w, `{"id":"TEST-1","aliases":["CVE-2099-0001"],"affected":[{"ranges":[{"type":"GIT","repo":"https://example.com/repo","events":[{"introduced":"0"},{"fixed":"fedcba9876543210fedcba9876543210fedcba98"}]}]}]}`)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &Client{client: srv.Client(), baseURL: srv.URL}
	res, incomplete, err := c.QueryCommits(context.Background(), []string{strings.ToUpper(sha), sha, "bad"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{sha: true, "bad": true}, incomplete)
	require.Len(t, res[sha], 1)
	require.Equal(t, "https://example.com/repo", res[sha][0].GitRepo())
	require.Equal(t, []string{"fedcba9876543210fedcba9876543210fedcba98"}, res[sha][0].FixedCommits())
	require.EqualValues(t, 3, reads.Load())
}

func TestCommitQueryWireShape(t *testing.T) {
	data, err := json.Marshal(batchQuery{Package: &batchPackage{Ecosystem: "Go", Name: "example.org/app"}, Version: "1.0.0"})
	require.NoError(t, err)
	require.JSONEq(t, `{"package":{"ecosystem":"Go","name":"example.org/app"},"version":"1.0.0"}`, string(data))
	data, err = json.Marshal(batchQuery{Package: &batchPackage{Ecosystem: "Go", Name: "example.org/app"}})
	require.NoError(t, err)
	require.JSONEq(t, `{"package":{"ecosystem":"Go","name":"example.org/app"},"version":""}`, string(data))
	data, err = json.Marshal(batchQuery{Commit: "0123456789abcdef0123456789abcdef01234567"})
	require.NoError(t, err)
	require.JSONEq(t, `{"commit":"0123456789abcdef0123456789abcdef01234567"}`, string(data))
}

func TestCommitQueryPaginationCapAndFailures(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	var pages int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			pages++
			fmt.Fprint(w, `{"results":[{"next_page_token":"again"}]}`)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c := &Client{client: srv.Client(), baseURL: srv.URL}
	_, incomplete, err := c.QueryCommits(context.Background(), []string{sha})
	require.NoError(t, err)
	require.Equal(t, maxQueryPages, pages)
	require.Equal(t, map[string]bool{sha: true}, incomplete)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = c.QueryCommits(ctx, []string{sha})
	require.ErrorIs(t, err, context.Canceled)
}

func TestCommitQueryAllHydrationsFail(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"TEST-1"}]}]}`)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	_, _, err := (&Client{client: srv.Client(), baseURL: srv.URL}).QueryCommits(context.Background(), []string{sha})
	require.ErrorContains(t, err, "all 1 advisory fetches failed")
}

func TestCommitQueriesChunkAtLimit(t *testing.T) {
	var batches []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []json.RawMessage `json:"queries"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		batches = append(batches, len(body.Queries))
		results := make([]map[string]any, len(body.Queries))
		for i := range results {
			results[i] = map[string]any{}
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"results": results}))
	}))
	defer srv.Close()
	commits := make([]string, maxBatch+1)
	for i := range commits {
		commits[i] = fmt.Sprintf("%040x", i)
	}
	result, incomplete, err := (&Client{client: srv.Client(), baseURL: srv.URL}).QueryCommits(context.Background(), commits)
	require.NoError(t, err)
	require.Empty(t, result)
	require.Empty(t, incomplete)
	require.Equal(t, []int{maxBatch, 1}, batches)
}

func TestFixedCommitsRequireOneRepository(t *testing.T) {
	var affected []affectedPkg
	require.NoError(t, json.Unmarshal([]byte(`[{"ranges":[{"type":"GIT","repo":"https://example.test/a","events":[{"fixed":"aaaa"}]},{"type":"GIT","repo":"https://example.test/b","events":[{"fixed":"bbbb"}]}]}]`), &affected))
	v := Vuln{ID: "TEST-1", affected: affected}
	require.Empty(t, v.GitRepo())
	require.Empty(t, v.FixedCommits())
	require.Empty(t, (Hit{Vuln: v}).FixedCommits())
}

func TestFixedCommitsRequireEveryGitRangeFixed(t *testing.T) {
	var affected []affectedPkg
	require.NoError(t, json.Unmarshal([]byte(`[{"ranges":[{"type":"GIT","repo":"https://example.test/a","events":[{"introduced":"0"},{"fixed":"aaaa"}]},{"type":"GIT","repo":"https://example.test/a","events":[{"introduced":"bbbb"},{"last_affected":"cccc"}]}]}]`), &affected))
	v := Vuln{ID: "TEST-1", affected: affected}
	require.Empty(t, v.FixedCommits())
	require.Empty(t, (Hit{Vuln: v}).FixedCommits())
}
