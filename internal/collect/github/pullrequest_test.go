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
	"time"

	"github.com/stretchr/testify/require"
)

// prServer serves the three calls a pull request read makes, and counts every
// request that is not a read: the read-only App must never send one.
func prServer(t *testing.T, files int, notFound bool) (*httptest.Server, *atomic.Int32) {
	srv, writes, _ := prServerCounting(t, files, notFound)
	return srv, writes
}

// prCalls counts what a reader asked of the server and records the scope of
// every token it minted.
type prCalls struct {
	mints, fileReads atomic.Int32
	scopes           chan tokenScope
	expiresIn        time.Duration
}

func prServerCounting(t *testing.T, files int, notFound bool) (*httptest.Server, *atomic.Int32, *prCalls) {
	t.Helper()
	var writes atomic.Int32
	calls := &prCalls{scopes: make(chan tokenScope, 16), expiresIn: time.Hour}
	mux := http.NewServeMux()
	mux.HandleFunc("/app/installations/67890/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		calls.mints.Add(1)
		var scope tokenScope
		_ = json.NewDecoder(r.Body).Decode(&scope)
		calls.scopes <- scope
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token": "inst", "permissions": map[string]string{"pull_requests": "read"},
			"expires_at": time.Now().Add(calls.expiresIn).UTC().Format(time.RFC3339),
		})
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
			"merge_commit_sha": "abc123", "merged_at": "2026-12-14T10:00:00Z", "created_at": "2026-12-10T08:30:00Z",
			"user": map[string]any{"login": "fix-bot"},
			"base": map[string]any{"ref": "main", "repo": map[string]any{"full_name": "acme-corp/infra"}},
		})
	})
	mux.HandleFunc("/repos/acme-corp/infra/pulls/7/files", func(w http.ResponseWriter, r *http.Request) {
		calls.fileReads.Add(1)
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
	return srv, &writes, calls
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

func TestPullRequestReader_ReadsStateWithoutFiles(t *testing.T) {
	srv, writes, calls := prServerCounting(t, 5, false)
	pr, err := readerFor(t, srv).PullRequest(context.Background(), "acme-corp/infra", 7)
	require.NoError(t, err)
	require.Equal(t, "acme-corp/infra", pr.Repo)
	require.Equal(t, 7, pr.Number)
	require.True(t, pr.Merged)
	require.Equal(t, "abc123", pr.MergeCommit)
	require.False(t, pr.MergedAt.IsZero())
	require.Equal(t, "fix-bot", pr.Author)
	require.Equal(t, time.Date(2026, 12, 10, 8, 30, 0, 0, time.UTC), pr.CreatedAt)
	require.Equal(t, "main", pr.BaseRef)
	require.Equal(t, "https://github.com/acme-corp/infra/pull/7", pr.HTMLURL)
	require.Zero(t, calls.fileReads.Load(), "a state read does not list files: a poll that sees no merge needs none")
	require.Zero(t, writes.Load(), "the read-only App only reads")
}

func TestPullRequestReader_ReadsFiles(t *testing.T) {
	srv, writes := prServer(t, 5, false)
	files, err := readerFor(t, srv).ChangedFiles(context.Background(), "acme-corp/infra", 7)
	require.NoError(t, err)
	require.True(t, files.Complete)
	require.Contains(t, files.Names, "dir/f000.tf")
	require.Contains(t, files.Names, "old/name.tf", "a rename lists the old name too")
	require.Zero(t, writes.Load())
}

func TestPullRequestReader_BoundsTheFileList(t *testing.T) {
	srv, _ := prServer(t, prFilesPerPage*prFilePages+50, false)
	files, err := readerFor(t, srv).ChangedFiles(context.Background(), "acme-corp/infra", 7)
	require.NoError(t, err)
	require.False(t, files.Complete, "files beyond the bound were left unread, and the result says so")
	require.Len(t, files.Names, prFilesPerPage*prFilePages+1)
}

func TestPullRequestReader_TokenIsScopedToOneRepoAndPullRequestsRead(t *testing.T) {
	srv, _, calls := prServerCounting(t, 1, false)
	_, err := readerFor(t, srv).PullRequest(context.Background(), "acme-corp/infra", 7)
	require.NoError(t, err)
	scope := <-calls.scopes
	require.Equal(t, []string{"infra"}, scope.Repositories, "the token reaches the one repo being read, not the installation")
	require.Equal(t, map[string]string{"pull_requests": "read"}, scope.Permissions)
}

func TestPullRequestReader_CachesTheTokenUntilItIsNearExpiry(t *testing.T) {
	srv, _, calls := prServerCounting(t, 1, false)
	r := readerFor(t, srv)
	clock := time.Now()
	r.now = func() time.Time { return clock }
	for i := 0; i < 3; i++ {
		_, err := r.PullRequest(context.Background(), "acme-corp/infra", 7)
		require.NoError(t, err)
	}
	_, err := r.ChangedFiles(context.Background(), "acme-corp/infra", 7)
	require.NoError(t, err)
	require.EqualValues(t, 1, calls.mints.Load(), "reads of one repo share one token")

	clock = clock.Add(time.Hour - time.Minute) // inside the refresh margin
	_, err = r.PullRequest(context.Background(), "acme-corp/infra", 7)
	require.NoError(t, err)
	require.EqualValues(t, 2, calls.mints.Load(), "a token about to expire is replaced")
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

// A mint that is slow for one repo must not hold up a read of another, and
// concurrent reads of one repo share one mint.
func TestPullRequestReader_AMintInFlightDoesNotBlockAnotherRepo(t *testing.T) {
	release := make(chan struct{})
	started := make(chan string, 8)
	var mints atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/app/installations/67890/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		var scope tokenScope
		_ = json.NewDecoder(r.Body).Decode(&scope)
		mints.Add(1)
		started <- scope.Repositories[0]
		if scope.Repositories[0] == "slow" {
			<-release
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "t-" + scope.Repositories[0], "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	})
	for _, name := range []string{"slow", "fast"} {
		mux.HandleFunc("/repos/acme-corp/"+name+"/pulls/1", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 1, "state": "open", "base": map[string]any{"ref": "main", "repo": map[string]any{"full_name": "acme-corp/" + name}}})
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	r := readerFor(t, srv)

	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, err := r.PullRequest(context.Background(), "acme-corp/slow", 1); done <- err }()
	}
	require.Equal(t, "slow", <-started)

	fastDone := make(chan error, 1)
	go func() { _, err := r.PullRequest(context.Background(), "acme-corp/fast", 1); fastDone <- err }()
	select {
	case err := <-fastDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("a read of another repo waited on a slow token mint")
	}

	close(release)
	require.NoError(t, <-done)
	require.NoError(t, <-done)
	require.EqualValues(t, 2, mints.Load(), "the two reads of the slow repo shared one mint, and the fast repo had its own")
}

func listServer(t *testing.T, total int) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var pages, nonGET atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/app/installations/67890/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "inst", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	})
	mux.HandleFunc("/repos/acme-corp/infra/pulls", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			nonGET.Add(1)
		}
		pages.Add(1)
		if r.URL.Query().Get("state") != "open" {
			t.Errorf("listing asked for state %q", r.URL.Query().Get("state"))
		}
		page := mustAtoi(r.URL.Query().Get("page"))
		var out []map[string]any
		for i := 0; i < listPerPage; i++ {
			n := (page-1)*listPerPage + i
			if n >= total {
				break
			}
			item := map[string]any{
				"number": n + 1, "html_url": fmt.Sprintf("https://github.com/acme-corp/infra/pull/%d", n+1), "body": "Vulngraph-Fix: tok", "created_at": "2026-12-10T08:30:00Z",
				"head": map[string]any{"ref": "vulngraph/fix-x", "repo": map[string]any{"full_name": "acme-corp/infra"}},
				"base": map[string]any{"repo": map[string]any{"full_name": "acme-corp/infra"}},
			}
			if n == 1 {
				item["head"] = map[string]any{"ref": "gone", "repo": nil} // a deleted fork
				item["body"] = string(make([]byte, 3*maxBodyRead))
			}
			out = append(out, item)
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &pages, &nonGET
}

func TestPullRequestReader_ListsOpenPullRequestsWithTheirHeadAndBody(t *testing.T) {
	srv, pages, nonGET := listServer(t, 5)
	got, complete, err := readerFor(t, srv).OpenPullRequests(context.Background(), "acme-corp/infra")
	require.NoError(t, err)
	require.True(t, complete)
	require.Len(t, got, 5)
	require.Equal(t, OpenCandidate{
		Number: 1, HTMLURL: "https://github.com/acme-corp/infra/pull/1", BaseRepo: "acme-corp/infra", HeadRepo: "acme-corp/infra",
		HeadRef: "vulngraph/fix-x", Body: "Vulngraph-Fix: tok", CreatedAt: time.Date(2026, 12, 10, 8, 30, 0, 0, time.UTC),
	}, got[0])
	require.Empty(t, got[1].HeadRepo, "a head repo that is gone is empty, so it never matches a tag")
	require.Len(t, got[1].Body, maxBodyRead, "a body is read only as far as a trailer could be")
	require.EqualValues(t, 1, pages.Load())
	require.Zero(t, nonGET.Load(), "listing only reads")
}

func TestPullRequestReader_TheListingIsPageLimited(t *testing.T) {
	srv, pages, _ := listServer(t, listPerPage*listPages+50)
	got, complete, err := readerFor(t, srv).OpenPullRequests(context.Background(), "acme-corp/infra")
	require.NoError(t, err)
	require.False(t, complete, "more open pull requests than were read, and it says so")
	require.Len(t, got, listPerPage*listPages)
	require.EqualValues(t, listPages, pages.Load(), "never an unbounded listing")

	_, _, err = readerFor(t, srv).OpenPullRequests(context.Background(), "noslash")
	require.Error(t, err)
}
