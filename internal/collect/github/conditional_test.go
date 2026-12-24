package github

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// conditionalGET sends one GET through doJSON on behalf of installation and
// decodes {"v": ...}.
func conditionalGET(t *testing.T, c *Collector, url, installation string) (string, error) {
	t.Helper()
	ctx := withETagScope(t.Context(), "https://api.example", installation)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer tok-"+installation)
	var out struct {
		V string `json:"v"`
	}
	err = c.doJSON(req, http.StatusOK, &out)
	return out.V, err
}

func keyFor(t *testing.T, url string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	require.NoError(t, err)
	return etagKey(req)
}

// One Collector serves every connector: one installation's body must never
// answer another's request, nor its reads evict another's entries.
func TestETagCacheIsKeptPerInstallation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"same"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"same"`)
		_, _ = w.Write([]byte(`{"v":"` + r.Header.Get("Authorization") + `"}`))
	}))
	defer srv.Close()
	c := newTestCollector(srv)

	got, err := conditionalGET(t, c, srv.URL+"/repos/o/r", "1")
	require.NoError(t, err)
	require.Equal(t, "Bearer tok-1", got)
	got, err = conditionalGET(t, c, srv.URL+"/repos/o/r", "2")
	require.NoError(t, err)
	require.Equal(t, "Bearer tok-2", got, "installation 2 was sent installation 1's ETag and served its body")
	got, err = conditionalGET(t, c, srv.URL+"/repos/o/r", "1")
	require.NoError(t, err)
	require.Equal(t, "Bearer tok-1", got, "a 304 answers from the installation's own body")

	one := c.etags.forScope(etagScopeOf(withETagScope(t.Context(), "https://api.example", "1")))
	two := c.etags.forScope(etagScopeOf(withETagScope(t.Context(), "https://api.example", "2")))
	require.NotSame(t, one, two)
	for i := range etagScopeBytes/etagMaxBody + 2 {
		one.put(keyFor(t, srv.URL+"/fill/"+string(rune('a'+i%26))+string(rune('a'+i/26))), "e", make([]byte, etagMaxBody))
	}
	_, _, ok := two.get(keyFor(t, srv.URL+"/repos/o/r"))
	require.True(t, ok, "installation 1 filling its cache evicts nothing of installation 2's")

	require.Nil(t, c.etags.forScope(""), "a request naming no installation is never cached")
}

// GitHub returns a leaked secret's plaintext unless the listing asks with
// hide_secret=true, and no GHAS alert body is kept past its request: an alert
// listing is the one answer that could carry a credential.
func TestGHASAlertReadsHideSecretsAndAreNeverKept(t *testing.T) {
	var mu sync.Mutex
	var secretQueries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/secret-scanning/") {
			mu.Lock()
			secretQueries = append(secretQueries, r.URL.RawQuery)
			mu.Unlock()
		}
		w.Header().Set("ETag", `"alerts"`)
		_, _ = w.Write([]byte(`[{"number":1,"state":"open","secret_type":"aws","secret":"PLAINTEXT-FIXTURE","repository":{"full_name":"org/r"}}]`))
	}))
	defer srv.Close()
	c := newTestCollector(srv)
	ctx := withETagScope(t.Context(), srv.URL, "1")
	r := repo{FullName: "org/r", Name: "r", DefaultBranch: "main"}
	active := map[string]repo{r.FullName: r}
	cutoff := time.Now().Add(-time.Hour)

	_, err := c.orgSecretScanningFindings(ctx, srv.URL, "tok", "org", active)
	require.NoError(t, err)
	c.repoSecretScanningAlerts(ctx, srv.URL, "tok", r)
	c.orgClosedGHAS(ctx, srv.URL, "tok", "org", true, true, active, active, cutoff)
	c.repoClosedSecretScanning(ctx, srv.URL, "tok", r, cutoff)
	_, err = c.orgCodeScanningFindings(ctx, srv.URL, "tok", "org", active)
	require.NoError(t, err)
	c.repoClosedCodeScanning(ctx, srv.URL, "tok", r, cutoff)

	require.Len(t, secretQueries, 4, "org and repo listings, open and resolved")
	for _, q := range secretQueries {
		values, err := url.ParseQuery(q)
		require.NoError(t, err)
		require.Equal(t, "true", values.Get("hide_secret"), "secret-scanning listing %q must not ask for the plaintext", q)
	}
	cache := c.etags.forScope(etagScopeOf(ctx))
	cache.mu.Lock()
	defer cache.mu.Unlock()
	require.Zero(t, cache.lru.Len(), "no GHAS alert body is kept")
}

func TestETagCacheErrorPaths(t *testing.T) {
	t.Run("a refused resource forgets its body", func(t *testing.T) {
		for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
			var calls atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) > 1 {
					w.WriteHeader(status)
					return
				}
				w.Header().Set("ETag", `"x"`)
				_, _ = w.Write([]byte(`{"v":"first"}`))
			}))
			c := newTestCollector(srv)
			_, err := conditionalGET(t, c, srv.URL+"/r", "1")
			require.NoError(t, err)
			cache := c.etags.forScope(etagScopeOf(withETagScope(t.Context(), "https://api.example", "1")))
			_, _, ok := cache.get(keyFor(t, srv.URL+"/r"))
			require.True(t, ok)
			_, err = conditionalGET(t, c, srv.URL+"/r", "1")
			require.Error(t, err)
			_, _, ok = cache.get(keyFor(t, srv.URL+"/r"))
			require.False(t, ok, "after a %d the kept body is not served again", status)
			srv.Close()
		}
	})
	t.Run("an undecodable kept body is forgotten", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotModified)
		}))
		defer srv.Close()
		c := newTestCollector(srv)
		cache := c.etags.forScope(etagScopeOf(withETagScope(t.Context(), "https://api.example", "1")))
		cache.put(keyFor(t, srv.URL+"/r"), `"x"`, []byte("not json"))
		_, err := conditionalGET(t, c, srv.URL+"/r", "1")
		require.Error(t, err)
		_, _, ok := cache.get(keyFor(t, srv.URL+"/r"))
		require.False(t, ok)
	})
	t.Run("a 304 with no kept body is an error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotModified)
		}))
		defer srv.Close()
		v, err := conditionalGET(t, newTestCollector(srv), srv.URL+"/r", "1")
		require.Error(t, err, "an empty 304 must not read as an answer")
		require.Empty(t, v)
	})
}

// Every installation's caches together stay under etagStoreBytes: past it the
// installation used least recently goes whole, and one left idle goes too.
func TestETagStoreBoundsEveryInstallationTogether(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := newETagStore()
	s.now = func() time.Time { return now }
	fill := func(scope string, bytes int) {
		c := s.forScope(scope)
		for i := 0; i < bytes/etagMaxBody; i++ {
			c.put(fmt.Sprintf("%s-%d", scope, i), "e", make([]byte, etagMaxBody-200))
		}
	}
	fill("a", 20<<20)
	now = now.Add(time.Minute)
	fill("b", 20<<20)
	now = now.Add(time.Minute)
	fill("c", 20<<20)
	now = now.Add(time.Minute)
	s.forScope("c")
	require.NotContains(t, s.byScope, "a", "the installation used least recently goes first")
	require.Contains(t, s.byScope, "b")
	total := 0
	for _, sc := range s.byScope {
		total += sc.cache.size()
	}
	require.LessOrEqual(t, total, etagStoreBytes)

	now = now.Add(etagScopeIdle + time.Hour)
	s.forScope("c")
	require.NotContains(t, s.byScope, "b", "an installation idle past etagScopeIdle is dropped")
	require.Contains(t, s.byScope, "c")
}
