package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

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
	for i := range etagCacheBytes/etagMaxBody + 2 {
		one.put(keyFor(t, srv.URL+"/fill/"+string(rune('a'+i%26))+string(rune('a'+i/26))), "e", make([]byte, etagMaxBody))
	}
	_, _, ok := two.get(keyFor(t, srv.URL+"/repos/o/r"))
	require.True(t, ok, "installation 1 filling its cache evicts nothing of installation 2's")

	require.Nil(t, c.etags.forScope(""), "a request naming no installation is never cached")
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
