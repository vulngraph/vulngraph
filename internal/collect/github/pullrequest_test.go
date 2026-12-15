package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// prServer serves the three calls a pull request read makes, and counts every
// request that is not a read: the read-only App must never send one.
func prServer(t *testing.T, files int, notFound bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var writes atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/app/installations/67890/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "inst", "permissions": map[string]string{"pull_requests": "read"}})
	})
	mux.HandleFunc("/repos/acme-corp/infra/pulls/7", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		if notFound {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number": 7, "html_url": "https://github.com/acme-corp/infra/pull/7", "state": "closed", "merged": true,
			"merge_commit_sha": "abc123", "merged_at": "2026-12-14T10:00:00Z",
			"base": map[string]any{"ref": "main", "repo": map[string]any{"full_name": "acme-corp/infra"}},
		})
	})
	mux.HandleFunc("/repos/acme-corp/infra/pulls/7/files", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		page := r.URL.Query().Get("page")
		var out []map[string]string
		for i := 0; i < prFilesPerPage; i++ {
			n := (mustAtoi(page)-1)*prFilesPerPage + i
			if n >= files {
				break
			}
			f := map[string]string{"filename": fmt.Sprintf("dir/f%03d.tf", n)}
			if n == 0 {
				f["previous_filename"] = "old/name.tf"
			}
			out = append(out, f)
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &writes
}

func mustAtoi(s string) int {
	var n int
	_, _ = fmt.Sscanf(s, "%d", &n)
	return n
}

func readerFor(t *testing.T, srv *httptest.Server) *PullRequestReader {
	t.Helper()
	cfg := validConfig(t)
	cfg["base_url"] = srv.URL
	r := NewPullRequestReader(func(context.Context, string) (map[string]string, error) { return cfg, nil })
	r.c = newTestCollector(srv)
	return r
}

func TestPullRequestReader_ReadsStateAndFiles(t *testing.T) {
	srv, writes := prServer(t, 5, false)
	pr, err := readerFor(t, srv).PullRequest(context.Background(), "acme-corp/infra", 7)
	require.NoError(t, err)
	require.Equal(t, "acme-corp/infra", pr.Repo)
	require.Equal(t, 7, pr.Number)
	require.True(t, pr.Merged)
	require.Equal(t, "abc123", pr.MergeCommit)
	require.False(t, pr.MergedAt.IsZero())
	require.Equal(t, "main", pr.BaseRef)
	require.Equal(t, "https://github.com/acme-corp/infra/pull/7", pr.HTMLURL)
	require.True(t, pr.FilesComplete)
	require.Contains(t, pr.Files, "dir/f000.tf")
	require.Contains(t, pr.Files, "old/name.tf", "a rename lists the old name too")
	require.Zero(t, writes.Load(), "the read-only App only reads")
}

func TestPullRequestReader_BoundsTheFileList(t *testing.T) {
	srv, _ := prServer(t, prFilesPerPage*prFilePages+50, false)
	pr, err := readerFor(t, srv).PullRequest(context.Background(), "acme-corp/infra", 7)
	require.NoError(t, err)
	require.False(t, pr.FilesComplete, "files beyond the bound were left unread, and the result says so")
	require.Len(t, pr.Files, prFilesPerPage*prFilePages+1)
}

func TestPullRequestReader_MissingPullRequestAndUnreadableCases(t *testing.T) {
	srv, _ := prServer(t, 1, true)
	_, err := readerFor(t, srv).PullRequest(context.Background(), "acme-corp/infra", 7)
	require.ErrorIs(t, err, ErrPullRequestNotFound)

	_, err = readerFor(t, srv).PullRequest(context.Background(), "acme-corp/infra", 0)
	require.Error(t, err)
	_, err = readerFor(t, srv).PullRequest(context.Background(), "noslash", 7)
	require.Error(t, err)

	none := NewPullRequestReader(func(context.Context, string) (map[string]string, error) {
		return nil, errors.New("no connector collects it")
	})
	_, err = none.PullRequest(context.Background(), "acme-corp/infra", 7)
	require.ErrorContains(t, err, "no connector")

	forbidden := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app/installations/67890/access_tokens" {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token":"t"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(forbidden.Close)
	_, err = readerFor(t, forbidden).PullRequest(context.Background(), "acme-corp/infra", 7)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrPullRequestNotFound, "a missing permission is not an absent pull request")
}
