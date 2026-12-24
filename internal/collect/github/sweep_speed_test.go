package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A partial read the per-repository caps stopped is the same partial read on
// every sweep of the same tree, so it is stored (and its coverage says
// partial) instead of being read again in full every sweep.
func TestCappedReadsAreStillTheTreesDerivation(t *testing.T) {
	var contents atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/git/trees/") {
			var entries []treeEntry
			for i := range harvestMaxFiles + 5 {
				entries = append(entries, treeEntry{Path: fmt.Sprintf("conf/f%03d.yaml", i), Type: "blob"})
			}
			_ = json.NewEncoder(w).Encode(treeResponse{SHA: strings.Repeat("a", 40), Tree: entries})
			return
		}
		contents.Add(1)
		_ = json.NewEncoder(w).Encode(contentResponse{Encoding: "base64", Content: base64.StdEncoding.EncodeToString([]byte("a: b\n"))})
	}))
	defer srv.Close()
	c := newTestCollector(srv)
	r := repo{FullName: "org/big", DefaultBranch: "main"}

	ctx, reads := withRepositoryReadCache(t.Context())
	defer reads.close()
	require.Len(t, c.fetchHarvestFiles(ctx, srv.URL, "tok", r), harvestMaxFiles)
	require.Len(t, c.listManifestPaths(ctx, srv.URL, "tok", r), k8sManifestMaxFiles)
	sha, complete := reads.observed()
	require.Equal(t, strings.Repeat("a", 40), sha)
	require.True(t, complete, "a cap is deterministic for a tree: the read is that tree's derivation")
	cov := reads.coverage()
	require.Equal(t, coveragePartial, cov[kindCloudIdentity], "and it says it is partial")
	require.Equal(t, coveragePartial, cov[kindK8sWorkload])
	require.EqualValues(t, harvestMaxFiles, contents.Load())
}

// An empty repository answers its tree listing 409; the five readers of its
// sources ask once between them.
func TestEmptyRepositoryTreeIsAskedOncePerRead(t *testing.T) {
	var trees atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		trees.Add(1)
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"message":"Git Repository is empty."}`))
	}))
	defer srv.Close()
	c := newTestCollector(srv)
	ctx, reads := withRepositoryReadCache(t.Context())
	defer reads.close()
	r := repo{FullName: "org/empty", DefaultBranch: "main"}
	for range 5 {
		_, ok := c.repoTree(ctx, srv.URL, "tok", r)
		require.False(t, ok, "an empty repository's sources stay unread, never clean")
	}
	require.EqualValues(t, 1, trees.Load())
	_, complete := reads.observed()
	require.False(t, complete)
}

// A review query GitHub cannot serve in time is asked again in halves; the
// repositories end up read, not unknown.
func TestCollectReviewRequirements_TimedOutBatchIsSplit(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var in struct {
			Query string `json:"query"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&in))
		aliases := bpQueryRe.FindAllStringSubmatch(in.Query, -1)
		if len(aliases) > reviewMinSplit*2 {
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		data := map[string]any{}
		for _, m := range aliases {
			data[m[1]] = map[string]any{"defaultBranchRef": map[string]any{
				"branchProtectionRule": map[string]any{"requiresApprovingReviews": true, "requiredApprovingReviewCount": 1},
				"rules":                map[string]any{"pageInfo": map[string]bool{"hasNextPage": false}, "nodes": []any{}},
			}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer srv.Close()
	c := newTestCollector(srv)
	names := make([]string, reviewBatchSize)
	bp := map[string]string{}
	for i := range names {
		names[i] = fmt.Sprintf("org/r%02d", i)
		bp[names[i]] = branchProtectionEnabled
	}
	reviews, _ := c.collectReviewRequirements(t.Context(), srv.URL, "tok", bpRepos(names...), bp)
	for _, name := range names {
		require.Equal(t, asset.ReviewRequired, reviews[name].State, name)
	}
	// 25 (504, three attempts) -> 12 (read) + 13 (504, three attempts) -> 6 + 7.
	require.EqualValues(t, 3+1+3+2, requests.Load())
}

func TestSBOMReadAllowed(t *testing.T) {
	const token = "sbom-allowed-token"
	t.Cleanup(func() { rateLimitStates.Delete(token) })
	reset := strconv.FormatInt(time.Now().Add(30*time.Minute).Unix(), 10)
	set := func(remaining, limit int) {
		resp := rateResp(strconv.Itoa(remaining), reset)
		resp.Header.Set("X-RateLimit-Limit", strconv.Itoa(limit))
		getRateState(token).update(resp)
	}
	require.True(t, sbomReadAllowed(t.Context(), token), "no response has reported a budget yet")
	set(5000, 12500)
	require.True(t, sbomReadAllowed(t.Context(), token))
	set(12500/sbomBudgetFloorShare+sbomCallsPerRead, 12500)
	require.False(t, sbomReadAllowed(t.Context(), token), "the floor is kept for the source scan")
	set(sbomBudgetFloorMin, 1000)
	require.False(t, sbomReadAllowed(t.Context(), token), "a small window keeps the fixed floor")

	set(5000, 12500)
	ctx, cancel := context.WithTimeout(t.Context(), sbomReportTimeout/2)
	defer cancel()
	require.False(t, sbomReadAllowed(ctx, token), "a read the sweep has no time to finish is not started")
}

// GraphQL and REST are separate budgets: a GraphQL answer must not overwrite
// what the token has left of REST.
func TestRateStateIsKeptPerResource(t *testing.T) {
	const token = "per-resource-token"
	t.Cleanup(func() {
		rateLimitStates.Delete(token)
		rateLimitStates.Delete(token + "\x00" + resourceGraphQL)
	})
	reset := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	core := rateResp("4000", reset)
	updateRateState(token, getRateState(token), core)
	gql := rateResp("10", reset)
	gql.Header.Set("X-RateLimit-Resource", resourceGraphQL)
	updateRateState(token, getRateState(token), gql)

	_, coreLeft, _ := getRateState(token).budget()
	_, gqlLeft, _ := getRateStateFor(token, resourceGraphQL).budget()
	require.Equal(t, 4000, coreLeft)
	require.Equal(t, 10, gqlLeft)
	require.Equal(t, resourceGraphQL, resourceOf(httptest.NewRequest(http.MethodPost, "https://ghe.example/api/graphql", nil)))
	require.Equal(t, resourceCore, resourceOf(httptest.NewRequest(http.MethodGet, "https://api.github.com/repos/o/r", nil)))
}

func TestAcquirePacesRequestStarts(t *testing.T) {
	s := &tokenRateState{slots: make(chan struct{}, 2), interval: 20 * time.Millisecond}
	start := time.Now()
	for range 4 {
		release, err := s.acquire(t.Context())
		require.NoError(t, err)
		release()
	}
	require.GreaterOrEqual(t, time.Since(start), 60*time.Millisecond, "four starts are three intervals apart at least")

	a, err := s.acquire(t.Context())
	require.NoError(t, err)
	b, err := s.acquire(t.Context())
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	_, err = s.acquire(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded, "no third request while two are in flight")
	a()
	b()
}

func TestETagCacheEvictsLeastRecentlyUsed(t *testing.T) {
	c := newETagCache(3 * (64 + 10 + 1 + 100))
	for i := range 3 {
		c.put(fmt.Sprintf("key%d", i), "e", make([]byte, 100))
	}
	_, _, ok := c.get("key0") // key0 is now the most recently used
	require.True(t, ok)
	c.put("key3", "e", make([]byte, 100))
	_, _, ok = c.get("key1")
	require.False(t, ok, "the least recently used entry goes first")
	for _, k := range []string{"key0", "key2", "key3"} {
		_, _, ok = c.get(k)
		require.True(t, ok, k)
	}
	c.put("big", "e", make([]byte, etagMaxBody+1))
	_, _, ok = c.get("big")
	require.False(t, ok, "a body over the bound is not kept")
}

func TestPlainTextIsOnlyWhatRESTWouldDecode(t *testing.T) {
	text := func(s string) *string { return &s }
	require.True(t, func() bool { _, ok := plainText(&prefetchBlob{Text: text("abc"), ByteSize: 3}, 3); return ok }())
	for name, b := range map[string]*prefetchBlob{
		"binary":      {Text: text("abc"), ByteSize: 3, IsBinary: true},
		"truncated":   {Text: text("abc"), ByteSize: 3, IsTruncated: true},
		"null text":   {ByteSize: 3},
		"other size":  {Text: text("abc"), ByteSize: 4},
		"replacement": {Text: text("a�"), ByteSize: 4},
	} {
		_, ok := plainText(b, b.ByteSize)
		if name == "other size" {
			_, ok = plainText(b, 3)
		}
		require.False(t, ok, name)
	}
	require.False(t, func() bool { _, ok := plainText(nil, 0); return ok }())
}
