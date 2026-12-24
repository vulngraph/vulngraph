package github

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	zlog "github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// costEstate is a fake GitHub that answers every request a sweep makes the
// way GitHub does for the parts that decide what a sweep costs: ETags and
// 304s on GETs, the heads and blob GraphQL queries, tree listings with blob
// IDs and sizes, and the async SBOM protocol. It counts each request by what
// it is for and whether GitHub's rate limit charges it (a 304 is free).
type costEstate struct {
	srv   *httptest.Server
	mu    sync.Mutex
	repos map[string]*costRepo
	// charged counts requests the rate limit charges, by kind and repository
	// ("" for installation-wide ones); free counts the 304s.
	charged map[string]map[string]int
	free    int
	graphql map[string]int
	// noHead names repositories whose alias the heads query fails.
	noHead map[string]bool
	// sbomLimited answers every SBOM generation with a rate limit that asks
	// for a one-second wait, short enough that a later read would try again.
	sbomLimited bool
}

type costRepo struct {
	files map[string]string
	// rev changes the tree SHA without changing a file.
	rev int
}

func (r *costRepo) treeSHA() string {
	sum := sha1.New()
	fmt.Fprintf(sum, "rev %d\n", r.rev)
	paths := make([]string, 0, len(r.files))
	for p := range r.files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		fmt.Fprintf(sum, "%s %s\n", p, blobSHA(r.files[p]))
	}
	return hex.EncodeToString(sum.Sum(nil))
}

func blobSHA(content string) string {
	sum := sha1.Sum([]byte("blob " + fmt.Sprint(len(content)) + "\x00" + content))
	return hex.EncodeToString(sum[:])
}

var (
	costRepoAliasRe = regexp.MustCompile(`(r\d+): repository\(owner:"([^"]+)", name:"([^"]+)"\)`)
	costBlobRe      = regexp.MustCompile(`(f\d+): object\(oid:"([0-9a-f]+)"\)`)
	costRepoRe      = regexp.MustCompile(`repository\(owner:"([^"]+)", name:"([^"]+)"\)`)
)

func newCostEstate(t *testing.T, n int) *costEstate {
	t.Helper()
	e := &costEstate{repos: map[string]*costRepo{}, charged: map[string]map[string]int{}, graphql: map[string]int{}}
	for i := range n {
		e.repos[fmt.Sprintf("org/repo%02d", i)] = &costRepo{files: map[string]string{
			".github/workflows/ci.yml": "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n",
			"deploy/app.yaml":          "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n",
			"infra/main.tf":            "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"b\"\n}\n",
			"scripts/release.sh":       "#!/bin/sh\necho release\n",
		}}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"ghs_cost","permissions":{"administration":"read"}}`))
	})
	mux.HandleFunc("POST /graphql", e.serveGraphQL)
	mux.HandleFunc("GET /", e.serveGET)
	e.srv = httptest.NewTLSServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *costEstate) charge(kind, repo string) {
	if e.charged[kind] == nil {
		e.charged[kind] = map[string]int{}
	}
	e.charged[kind][repo]++
}

// count is the charged requests of kind for repo, or for every repository
// when repo is "*".
func (e *costEstate) count(kind, repo string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if repo != "*" {
		return e.charged[kind][repo]
	}
	n := 0
	for _, v := range e.charged[kind] {
		n += v
	}
	return n
}

func (e *costEstate) reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.charged, e.free, e.graphql = map[string]map[string]int{}, 0, map[string]int{}
}

// reply writes body as a GET answer with its ETag, or 304 when the request
// already holds it.
func (e *costEstate) reply(w http.ResponseWriter, req *http.Request, kind, repo string, body any) {
	b, _ := json.Marshal(body)
	sum := sha256.Sum256(b)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("X-RateLimit-Resource", resourceCore)
	if req.Header.Get("If-None-Match") == etag {
		e.free++
		w.WriteHeader(http.StatusNotModified)
		return
	}
	e.charge(kind, repo)
	_, _ = w.Write(b)
}

func (e *costEstate) serveGET(w http.ResponseWriter, req *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	path := req.URL.Path
	if path == "/installation/repositories" {
		names := make([]string, 0, len(e.repos))
		for name := range e.repos {
			names = append(names, name)
		}
		sort.Strings(names)
		var repos []map[string]any
		for _, name := range names {
			repos = append(repos, map[string]any{"name": strings.TrimPrefix(name, "org/"), "full_name": name, "default_branch": "main",
				"visibility": "private", "pushed_at": "2020-01-01T00:00:00Z", "owner": map[string]string{"login": "org", "type": "Organization"}})
		}
		e.reply(w, req, "listing", "", map[string]any{"total_count": len(repos), "repositories": repos})
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(path, "/repos/"), "/", 3)
	if !strings.HasPrefix(path, "/repos/") || len(parts) < 2 || e.repos[parts[0]+"/"+parts[1]] == nil {
		e.charge("other", "")
		http.NotFound(w, req)
		return
	}
	name, r := parts[0]+"/"+parts[1], e.repos[parts[0]+"/"+parts[1]]
	rest := ""
	if len(parts) == 3 {
		rest = parts[2]
	}
	switch {
	case rest == "":
		e.reply(w, req, "security_analysis", name, map[string]any{"security_and_analysis": map[string]any{"secret_scanning": map[string]string{"status": "enabled"}}})
	case strings.HasPrefix(rest, "git/trees/"):
		var entries []treeEntry
		for p, content := range r.files {
			entries = append(entries, treeEntry{Path: p, Type: "blob", SHA: blobSHA(content), Size: int64(len(content))})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
		e.reply(w, req, "tree", name, treeResponse{SHA: r.treeSHA(), Tree: entries})
	case strings.HasPrefix(rest, "contents/"):
		content, ok := r.files[strings.TrimPrefix(rest, "contents/")]
		if !ok {
			e.charge("contents", name)
			http.NotFound(w, req)
			return
		}
		e.reply(w, req, "contents", name, map[string]any{"encoding": "base64", "size": len(content), "content": base64.StdEncoding.EncodeToString([]byte(content))})
	case rest == "dependency-graph/sbom/generate-report":
		e.charge("sbom", name)
		if e.sbomLimited {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"sbom_url":%q}`, "https://"+req.Host+"/repos/"+name+"/dependency-graph/sbom/fetch-report/"+sbomFixtureUUID)
	case strings.HasPrefix(rest, "dependency-graph/sbom/fetch-report/"):
		e.charge("sbom", name)
		w.Header().Set("Location", "https://"+req.Host+"/repos/"+name+"/dependency-graph/sbom/report")
		w.WriteHeader(http.StatusFound)
	case rest == "dependency-graph/sbom/report":
		fmt.Fprint(w, `{"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","packages":[{"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:golang/example.com/lib@v1.0.0"}]}]}`)
	default:
		e.charge("other", name)
		http.NotFound(w, req)
	}
}

func (e *costEstate) serveGraphQL(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	var in struct {
		Query string `json:"query"`
	}
	_ = json.Unmarshal(body, &in)
	e.mu.Lock()
	defer e.mu.Unlock()
	w.Header().Set("X-RateLimit-Resource", resourceGraphQL)
	data := map[string]any{}
	switch {
	case strings.Contains(in.Query, "object(oid:"):
		e.graphql["blobs"]++
		m := costRepoRe.FindStringSubmatch(in.Query)
		r := e.repos[m[1]+"/"+m[2]]
		byOID := map[string]string{}
		for _, content := range r.files {
			byOID[blobSHA(content)] = content
		}
		files := map[string]any{}
		for _, f := range costBlobRe.FindAllStringSubmatch(in.Query, -1) {
			if content, ok := byOID[f[2]]; ok {
				files[f[1]] = map[string]any{"text": content, "isBinary": false, "isTruncated": false, "byteSize": len(content)}
			}
		}
		data["repository"] = files
	case strings.Contains(in.Query, "target{ ... on Commit{ tree{ oid } } }"):
		e.graphql["heads"]++
		for _, m := range costRepoAliasRe.FindAllStringSubmatch(in.Query, -1) {
			if e.noHead[m[2]+"/"+m[3]] {
				continue
			}
			r := e.repos[m[2]+"/"+m[3]]
			data[m[1]] = map[string]any{"defaultBranchRef": map[string]any{"name": "main", "target": map[string]any{"tree": map[string]string{"oid": r.treeSHA()}}}}
		}
	default:
		// Branch rules, settings, CODEOWNERS and context files: one query per
		// batch each, whatever they answer.
		e.graphql["other"]++
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func costSweep(t *testing.T, c *Collector) collect.Result {
	t.Helper()
	cfg := validConfig(t)
	cfg[collect.ConnectorIDConfigKey] = "conn-cost"
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	return res
}

// TestSweepCost pins what a sweep costs per repository against GitHub's rate
// limit: a cold sweep lists each tree once and reads every file in GraphQL
// batches; an unchanged sweep charges nothing per repository (heads name the
// trees, stored derivations and SBOMs serve the rows, and the metadata GET is
// a 304); a sweep after one push reads that repository alone.
func TestSweepCost(t *testing.T) {
	const n = 30
	e := newCostEstate(t, n)
	c := newTestCollector(e.srv)
	c.SetDerivationStore(newFakeDerivationStore())

	cold := costSweep(t, c)
	require.False(t, cold.Partial, "reasons: %v", cold.PartialReasons)
	for name := range e.repos {
		require.Equal(t, 1, e.count("tree", name), "%s: one tree listing, shared by every reader", name)
		require.Zero(t, e.count("contents", name), "%s: every file comes in the GraphQL batch", name)
		require.Equal(t, 2, e.count("sbom", name), "%s: generate and one poll", name)
		require.Equal(t, 1, e.count("security_analysis", name), name)
	}
	require.Equal(t, n, e.graphql["blobs"], "one blob batch per repository")
	require.Equal(t, 1, e.graphql["heads"], "one heads query per hundred repositories")

	e.reset()
	unchanged := costSweep(t, c)
	require.False(t, unchanged.Partial, "reasons: %v", unchanged.PartialReasons)
	for _, kind := range []string{"tree", "contents", "sbom", "security_analysis"} {
		require.Zero(t, e.count(kind, "*"), "an unchanged sweep charges no %s request", kind)
	}
	require.Equal(t, n+1, e.free, "the metadata of each repository and the listing come back 304")
	require.Zero(t, e.graphql["blobs"])
	require.Equal(t, 1, e.graphql["heads"])
	require.Equal(t, len(cold.Assets), len(unchanged.Assets), "the stored rows are every row of the read")

	e.reset()
	e.mu.Lock()
	e.repos["org/repo07"].files["deploy/app.yaml"] += "  labels: {}\n"
	e.mu.Unlock()
	pushed := costSweep(t, c)
	require.False(t, pushed.Partial, "reasons: %v", pushed.PartialReasons)
	require.Equal(t, 1, e.count("tree", "*"), "only the pushed repository lists its tree")
	require.Equal(t, 1, e.count("tree", "org/repo07"))
	require.Zero(t, e.count("contents", "*"))
	require.Equal(t, 1, e.graphql["blobs"])
	require.Equal(t, 2, e.count("sbom", "*"), "only the pushed repository's SBOM is read again")
}

// A sweep that ran out of time must say where its time and requests went:
// one info line per sweep, with every phase's wall time and requests.
func TestSweepLogsItsPhasesOnce(t *testing.T) {
	e := newCostEstate(t, 3)
	c := newTestCollector(e.srv)
	c.SetDerivationStore(newFakeDerivationStore())
	var buf bytes.Buffer
	old := zlog.Logger
	zlog.Logger = zerolog.New(zerolog.SyncWriter(&buf))
	t.Cleanup(func() { zlog.Logger = old })

	costSweep(t, c)

	var lines []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &m))
		if m["message"] == "github: sweep phases" {
			lines = append(lines, m)
		}
	}
	require.Len(t, lines, 1)
	require.Equal(t, "info", lines[0]["level"])
	phases := lines[0]["phases"].(map[string]any)
	for _, name := range []string{"repos", "ghas", "branch_rules", "repo_settings", "codeowners", "context_files", "heads", "app_inventory", "org_posture", "sources", "sbom"} {
		require.Contains(t, phases, name)
	}
	require.EqualValues(t, 3, phases["sources"].(map[string]any)["rest"], "one tree listing per repository")
	require.EqualValues(t, 6, phases["sbom"].(map[string]any)["rest"], "generate and poll per repository")
}

// A heads batch that leaves some repositories unread still reads the SBOMs of
// the rest beside the source scan; the unread ones are read after it, with the
// tree their sources listed, so their SBOMs are stored too.
func TestSweepWithSomeHeadsUnreadReadsEverySBOM(t *testing.T) {
	e := newCostEstate(t, 6)
	e.noHead = map[string]bool{"org/repo02": true}
	c := newTestCollector(e.srv)
	c.SetDerivationStore(newFakeDerivationStore())

	first := costSweep(t, c)
	require.False(t, first.Partial, "reasons: %v", first.PartialReasons)
	for _, a := range first.Assets {
		if a.Type == "github_repo" {
			require.Equal(t, coverageComplete, a.Metadata["sbom_coverage"], a.ID)
		}
	}
	require.Equal(t, 2, e.count("sbom", "org/repo02"))

	e.reset()
	costSweep(t, c)
	require.Zero(t, e.count("sbom", "*"), "every SBOM, the headless repository's too, was stored under its tree")
	require.Zero(t, e.count("tree", "*"), "without a head it lists its tree, which comes back a free 304")
}

func TestSplitByHead(t *testing.T) {
	repos := []repo{{FullName: "o/a", DefaultBranch: "main"}, {FullName: "o/b", DefaultBranch: "main"}, {FullName: "o/c", DefaultBranch: "main"}, {FullName: "o/d", Archived: true}}
	cache := derivationCache{store: newFakeDerivationStore(), connectorID: "c", heads: map[string]string{"o/a": strings.Repeat("a", 40), "o/c": ""}}
	beside, after := splitByHead(repos, cache)
	require.Equal(t, []string{"o/a", "o/c", "o/d"}, repoNames(beside))
	require.Equal(t, []string{"o/b"}, repoNames(after))
	beside, after = splitByHead(repos, derivationCache{})
	require.Len(t, beside, 4, "without a store no SBOM needs a tree")
	require.Empty(t, after)
}

// A rate limit in the SBOM reads beside the source scan also stops the reads
// after it: the repositories the heads query missed are not asked, and are
// counted deferred, their SBOMs unknown.
func TestSBOMRateLimitStopsTheSecondPass(t *testing.T) {
	e := newCostEstate(t, 6)
	e.noHead = map[string]bool{"org/repo02": true}
	e.sbomLimited = true
	c := newTestCollector(e.srv)
	c.SetDerivationStore(newFakeDerivationStore())

	res := costSweep(t, c)
	require.Zero(t, e.count("sbom", "org/repo02"), "the second pass is not asked once the first was rate limited")
	for _, a := range res.Assets {
		if a.ID == "org/repo02" {
			require.Equal(t, coverageUnknown, a.Metadata["sbom_coverage"])
		}
	}
	require.True(t, res.Partial)
}
