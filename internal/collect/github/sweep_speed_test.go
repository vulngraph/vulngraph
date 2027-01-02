package github

import (
	"bytes"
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

	"github.com/rs/zerolog"
	zlog "github.com/rs/zerolog/log"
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

// The Terraform cap is the same: the first iacMaxFiles files of a tree are
// read on every sweep, so the partial read is stored and stays partial.
func TestTerraformCapIsStillTheTreesDerivation(t *testing.T) {
	var contents atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/git/trees/") {
			var entries []treeEntry
			for i := range iacMaxFiles + 5 {
				entries = append(entries, treeEntry{Path: fmt.Sprintf("infra/m%03d.tf", i), Type: "blob"})
			}
			_ = json.NewEncoder(w).Encode(treeResponse{SHA: strings.Repeat("b", 40), Tree: entries})
			return
		}
		contents.Add(1)
		_ = json.NewEncoder(w).Encode(contentResponse{Encoding: "base64", Content: base64.StdEncoding.EncodeToString([]byte("locals {}\n"))})
	}))
	defer srv.Close()
	c := newTestCollector(srv)
	ctx, reads := withRepositoryReadCache(t.Context())
	defer reads.close()

	files, incomplete := c.fetchTerraformFiles(ctx, srv.URL, "tok", repo{FullName: "org/infra", DefaultBranch: "main"})
	require.Len(t, files, iacMaxFiles)
	require.True(t, incomplete)
	_, complete := reads.observed()
	require.True(t, complete, "the cap is deterministic for a tree: the read is that tree's derivation")
	require.Equal(t, coveragePartial, reads.coverage()[kindTFResource], "and it says it is partial")
	require.EqualValues(t, iacMaxFiles, contents.Load())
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
	// 25 (504) -> 12 (read) + 13 (504) -> 6 + 7, each query sent once: a
	// timed-out query is split, never sent again as it was.
	require.EqualValues(t, 1+1+1+2, requests.Load())
}

// A GraphQL rate limit is not a query too large: splitting it only spends
// more of the budget that is gone.
func TestCollectReviewRequirements_RateLimitIsNotSplit(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"data":null,"errors":[{"type":"RATE_LIMITED","message":"API rate limit exceeded"}]}`))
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
	require.EqualValues(t, 1, requests.Load())
	for _, name := range names {
		require.Equal(t, asset.UnknownReview(), reviews[name], "unread is unknown, never not-required")
	}
}

// A GraphQL outage must not hold the sweep: the review read stops at its
// budget and leaves what it did not read unknown.
func TestCollectReviewRequirements_PhaseBudgetBoundsAnOutage(t *testing.T) {
	old := reviewPhaseBudget
	reviewPhaseBudget = 200 * time.Millisecond
	t.Cleanup(func() { reviewPhaseBudget = old })
	hung := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select { // GitHub never answers
		case <-r.Context().Done():
		case <-hung:
		}
	}))
	defer srv.Close()
	defer close(hung)
	c := newTestCollector(srv)
	names := make([]string, 4*reviewBatchSize)
	bp := map[string]string{}
	for i := range names {
		names[i] = fmt.Sprintf("org/r%03d", i)
		bp[names[i]] = branchProtectionEnabled
	}
	var logs bytes.Buffer
	oldLogger := zlog.Logger
	zlog.Logger = zerolog.New(zerolog.SyncWriter(&logs))
	t.Cleanup(func() { zlog.Logger = oldLogger })
	// The test's own deadline stands in for the sweep's: without the phase
	// budget the read is held until it, and the elapsed time says so, instead
	// of hanging on a server that never answers.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := time.Now()
	reviews, _ := c.collectReviewRequirements(ctx, srv.URL, "tok", bpRepos(names...), bp)
	require.Less(t, time.Since(start), 5*time.Second)
	for _, name := range names {
		require.Equal(t, asset.UnknownReview(), reviews[name])
	}
	require.Contains(t, logs.String(), "review budget exhausted", "the unknown tail says why")
	require.Contains(t, logs.String(), fmt.Sprintf(`"unread":%d`, 3*reviewBatchSize), "the batches never started are counted")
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
	past := sbomGuaranteedReads // reads past the guaranteed few
	require.True(t, sbomReadAllowed(t.Context(), token, past), "no response has reported a budget yet")
	set(5000, 12500)
	require.True(t, sbomReadAllowed(t.Context(), token, past))
	set(12500/sbomBudgetFloorShare+sbomCallsPerRead, 12500)
	require.False(t, sbomReadAllowed(t.Context(), token, past), "the floor is kept for the source scan")
	require.True(t, sbomReadAllowed(t.Context(), token, 0), "the first reads of a pass are not starved by the scan")
	require.True(t, sbomReadAllowed(t.Context(), token, sbomGuaranteedReads-1))
	set(sbomBudgetFloorMin, 1000)
	require.False(t, sbomReadAllowed(t.Context(), token, past), "a small window keeps the fixed floor")
	set(sbomGuaranteedFloor+sbomCallsPerRead, 12500)
	require.False(t, sbomReadAllowed(t.Context(), token, 0), "a guaranteed read still leaves the hard floor")

	set(5000, 12500)
	ctx, cancel := context.WithTimeout(t.Context(), sbomReportTimeout/2)
	defer cancel()
	require.False(t, sbomReadAllowed(ctx, token, 0), "a read the sweep has no time to finish is not started")
}

func TestSBOMReserve(t *testing.T) {
	now := time.Now()
	at := func(left time.Duration) (time.Duration, bool) {
		ctx, cancel := context.WithDeadline(t.Context(), now.Add(left))
		defer cancel()
		stop, ok := sbomReserve(ctx, now)
		return now.Add(left).Sub(stop), ok
	}
	_, ok := sbomReserve(t.Context(), now)
	require.False(t, ok, "a sweep with no deadline holds nothing back")
	for _, tc := range []struct {
		left, reserve time.Duration
		ok            bool
	}{
		{20 * time.Minute, 4 * time.Minute, true},
		{60 * time.Minute, sbomReserveMax, true},
		{10 * time.Minute, 2 * sbomReportTimeout, true},
		{6 * time.Minute, 0, false},
	} {
		reserve, ok := at(tc.left)
		require.Equal(t, tc.ok, ok, tc.left)
		if ok {
			require.Equal(t, tc.reserve, reserve, tc.left)
		}
	}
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

// A file the REST contents API would not inline (over 1 MB) is never batched:
// its answer must not depend on whether its batch succeeded.
func TestPrefetchLeavesFilesRESTWouldNotInlineToTheirReader(t *testing.T) {
	sizes := map[string]int64{"a.tf": 10, "b.tf": 10, "c.tf": 10, "big.tf": prefetchMaxFileBytes, "edge.tf": prefetchMaxFileBytes - 1}
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/git/trees/") {
			var entries []treeEntry
			for p, n := range sizes {
				entries = append(entries, treeEntry{Path: p, Type: "blob", Size: n, SHA: fmt.Sprintf("%040x", len(p))})
			}
			_ = json.NewEncoder(w).Encode(treeResponse{SHA: strings.Repeat("c", 40), Tree: entries})
			return
		}
		var in struct {
			Query string `json:"query"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&in))
		asked = append(asked, in.Query)
		_, _ = w.Write([]byte(`{"data":{"repository":{}}}`))
	}))
	defer srv.Close()
	c := newTestCollector(srv)
	ctx, reads := withRepositoryReadCache(t.Context())
	defer reads.close()
	c.prefetchSources(ctx, srv.URL, "tok", repo{FullName: "org/r", DefaultBranch: "main"})
	require.Len(t, asked, 1)
	require.Equal(t, 4, strings.Count(asked[0], "object(oid:"), "the three small files and the one just under the bound")
	require.NotContains(t, asked[0], fmt.Sprintf("%040x", len("big.tf")))
}
