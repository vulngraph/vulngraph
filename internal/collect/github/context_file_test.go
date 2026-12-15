package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/knowledge/contextfile"
)

var ctxQueryRe = regexp.MustCompile(`(r\d+): repository\(owner:"([^"]+)", name:"([^"]+)"\)`)

// ctxServer answers the context-file query from files (repo → text). A repo in
// forbidden answers with a per-alias error; reject answers every query with a
// query-level error. It records the size of each query and every expression asked.
type ctxServer struct {
	*httptest.Server
	mu          sync.Mutex
	batches     []int
	expressions map[string]bool
}

// sizes overrides the byteSize a repo's blob reports, and truncated marks blobs the API cut.
var (
	sizes     = map[string]int{}
	truncated = map[string]bool{}
)

func newCtxServer(t *testing.T, files map[string]string, forbidden map[string]bool, reject bool) *ctxServer {
	t.Helper()
	s := &ctxServer{expressions: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Query string `json:"query"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&in))
		w.Header().Set("Content-Type", "application/json")
		if reject {
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"data": nil, "errors": []map[string]any{{"message": "complexity"}}}))
			return
		}
		matches := ctxQueryRe.FindAllStringSubmatch(in.Query, -1)
		s.mu.Lock()
		s.batches = append(s.batches, len(matches))
		for _, m := range regexp.MustCompile(`expression:"([^"]+)"`).FindAllStringSubmatch(in.Query, -1) {
			s.expressions[m[1]] = true
		}
		s.mu.Unlock()
		data := map[string]any{}
		var errs []map[string]any
		for _, m := range matches {
			alias, full := m[1], m[2]+"/"+m[3]
			if forbidden[full] {
				data[alias] = nil
				errs = append(errs, map[string]any{"path": []any{alias}, "type": "FORBIDDEN", "message": "no"})
				continue
			}
			size := len(files[full])
			if n, ok := sizes[full]; ok {
				size = n
			}
			if text, ok := files[full]; ok {
				data[alias] = map[string]any{"id": "node-" + full, "f": map[string]any{"oid": "oid-" + full, "text": text, "byteSize": size, "isTruncated": truncated[full]}}
			} else {
				data[alias] = map[string]any{"id": "node-" + full, "f": nil}
			}
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"data": data, "errors": errs}))
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

// newContextCollector wires the real parser, which lives in the note domain: the
// collector itself is handed it and imports only the contextfile leaf, so this test
// is the one place that needs both.
func newContextCollector(srv *httptest.Server) *Collector {
	c := newTestCollector(srv)
	c.SetContextFileParser(note.ParseContextFile)
	return c
}

const ctxGood = "version: 1\nrunbook: https://wiki.example.com/net\ndeploys:\n  - account: '111'\n"

func TestCollectContextFiles(t *testing.T) {
	files := map[string]string{
		"org/infra":   ctxGood,
		"org/invalid": "version: 1\nrunbook: http://x.example.com\nowner: me\nreviewers: [team-a]\n",
		"org/v2":      "version: 2\n",
		"org/huge":    "version: 1\n#" + strings.Repeat("x", contextfile.MaxBytes),
	}
	srv := newCtxServer(t, files, map[string]bool{"org/secret": true}, false)
	c := newContextCollector(srv.Server)

	got := c.collectContextFiles(context.Background(), srv.URL, "tok",
		append(bpRepos("org/infra", "org/invalid", "org/v2", "org/huge", "org/none", "org/secret"),
			repo{FullName: "org/archived", DefaultBranch: "main", Archived: true}))

	infra := got["org/infra"]
	require.Equal(t, asset.ContextFilePresent, infra[asset.MetaContextFile])
	require.Equal(t, "oid-org/infra", infra[asset.MetaContextSHA])
	require.Equal(t, "0", infra[asset.MetaContextSkipped])
	var claims []contextfile.Claim
	require.NoError(t, json.Unmarshal([]byte(infra[asset.MetaContextClaims]), &claims))
	require.Len(t, claims, 2)
	require.Equal(t, note.RelationRunbook, claims[0].Relation)
	require.Equal(t, note.SubjectRepo, claims[0].SubjectKind)

	invalid := got["org/invalid"]
	require.Equal(t, "1", invalid[asset.MetaContextSkipped], "the http runbook is skipped and counted")
	require.Equal(t, "1", invalid[asset.MetaContextIgnored], "the unknown key is counted")
	require.Contains(t, invalid[asset.MetaContextClaims], "team-a", "a valid entry beside the invalid one is kept")

	v2 := got["org/v2"]
	require.Equal(t, asset.ContextFilePresent, v2[asset.MetaContextFile])
	require.Equal(t, "version must be 1", v2[asset.MetaContextReason])
	require.NotContains(t, v2, asset.MetaContextClaims)

	huge := got["org/huge"]
	require.Equal(t, asset.ContextFilePresent, huge[asset.MetaContextFile], "an oversized file was read")
	require.Equal(t, "1", huge[asset.MetaContextSkipped], "and is counted as dropped")
	require.Contains(t, huge[asset.MetaContextReason], "larger than")
	require.NotContains(t, huge, asset.MetaContextClaims, "it is dropped whole, not cut")

	require.Equal(t, map[string]string{asset.MetaContextFile: asset.ContextFileAbsent, asset.MetaContextRepoID: "node-org/none"}, got["org/none"])
	require.Equal(t, map[string]string{asset.MetaContextFile: asset.ContextFileUnread}, got["org/secret"],
		"an unreadable repo is unread, never absent")
	require.NotContains(t, got, "org/archived")
}

func TestCollectContextFiles_ReadsTheDefaultBranchOnly(t *testing.T) {
	srv := newCtxServer(t, map[string]string{"org/a": ctxGood}, nil, false)
	c := newContextCollector(srv.Server)
	c.collectContextFiles(context.Background(), srv.URL, "tok", bpRepos("org/a"))
	require.Equal(t, map[string]bool{"HEAD:.vulngraph/context.yaml": true}, srv.expressions,
		"HEAD of the repo is its default branch; no other ref is ever asked for")
}

func TestCollectContextFiles_BatchesAreBounded(t *testing.T) {
	var names []string
	for i := range 2*ctxBatchSize + 7 {
		names = append(names, fmt.Sprintf("org/r%03d", i))
	}
	srv := newCtxServer(t, nil, nil, false)
	c := newContextCollector(srv.Server)
	got := c.collectContextFiles(context.Background(), srv.URL, "tok", bpRepos(names...))
	require.Equal(t, []int{ctxBatchSize, ctxBatchSize, 7}, srv.batches)
	require.Len(t, got, len(names))
}

func TestCollectContextFiles_RejectedQueryIsUnreadAndKeepsTheStoredRead(t *testing.T) {
	srv := newCtxServer(t, nil, nil, true)
	c := newContextCollector(srv.Server)
	c.SetPriorRepoMetadata(func(_ context.Context, ids []string) (map[string]map[string]string, error) {
		require.Equal(t, []string{"org/a", "org/b"}, ids)
		return map[string]map[string]string{"org/a": {
			asset.MetaContextFile: asset.ContextFilePresent, asset.MetaContextSHA: "old-sha", asset.MetaContextSkipped: "2",
			asset.MetaContextClaims: `[{"relation":"runbook"}]`,
		}}, nil
	})
	got := c.collectContextFiles(context.Background(), srv.URL, "tok", bpRepos("org/a", "org/b"))
	require.Equal(t, map[string]string{
		asset.MetaContextFile: asset.ContextFileUnread, asset.MetaContextSHA: "old-sha", asset.MetaContextSkipped: "2",
	}, got["org/a"], "unread says so, and keeps what was last read about the file")
	require.Equal(t, map[string]string{asset.MetaContextFile: asset.ContextFileUnread}, got["org/b"])
}

func TestCollectContextFiles_StampsTheRepoNodeId(t *testing.T) {
	srv := newCtxServer(t, map[string]string{"org/a": ctxGood}, nil, false)
	got := newContextCollector(srv.Server).collectContextFiles(context.Background(), srv.URL, "tok", bpRepos("org/a", "org/none"))
	require.Equal(t, "node-org/a", got["org/a"][asset.MetaContextRepoID])
	require.Equal(t, "node-org/none", got["org/none"][asset.MetaContextRepoID], "also when there is no file")
}

// A blob whose reported size is over the bound is dropped whole whatever text came with it.
func TestCollectContextFiles_DropsABlobTheAPISaysIsTooLarge(t *testing.T) {
	sizes["org/big"], truncated["org/cut"] = contextfile.MaxBytes+1, true
	t.Cleanup(func() { delete(sizes, "org/big"); delete(truncated, "org/cut") })
	srv := newCtxServer(t, map[string]string{"org/big": ctxGood, "org/cut": ctxGood}, nil, false)
	got := newContextCollector(srv.Server).collectContextFiles(context.Background(), srv.URL, "tok", bpRepos("org/big", "org/cut"))
	for _, name := range []string{"org/big", "org/cut"} {
		require.Equal(t, asset.ContextFilePresent, got[name][asset.MetaContextFile], name)
		require.Equal(t, "1", got[name][asset.MetaContextSkipped], name)
		require.Contains(t, got[name][asset.MetaContextReason], "larger than", name)
		require.NotContains(t, got[name], asset.MetaContextClaims, name)
	}
}

func TestCollectContextFiles_NoParserReadsNothing(t *testing.T) {
	srv := newCtxServer(t, map[string]string{"org/a": ctxGood}, nil, false)
	require.Empty(t, newTestCollector(srv.Server).collectContextFiles(context.Background(), srv.URL, "tok", bpRepos("org/a")))
	require.Empty(t, srv.batches, "and asks GitHub for nothing")
}

func TestCollectContextFiles_AnOversizedAnswerIsUnread(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"r0":{"id":"x","f":null}},"pad":"` + strings.Repeat("x", ctxMaxResponse) + `"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	got := newContextCollector(srv).collectContextFiles(context.Background(), srv.URL, "tok", bpRepos("org/a"))
	require.Equal(t, map[string]string{asset.MetaContextFile: asset.ContextFileUnread}, got["org/a"])
}
