package httpsrv

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/readcache"
)

func TestCachedReadIsolationAndErrors(t *testing.T) {
	cache := readcache.New[cachedResponse](time.Minute, 64)
	calls := 0
	h := cachedRead(cache, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.RawQuery == "error" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, session := auth.UserFromContext(r.Context())
		_, key := auth.APIKeyFromContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"creators":%t}`, session && !key)
	})
	request := func(ctx context.Context, target string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx))
		return w
	}
	session := auth.ContextWithUser(context.Background(), auth.User{})
	apiKey := auth.ContextWithAPIKey(session, auth.APIKeyRecord{})
	require.JSONEq(t, `{"creators":true}`, request(session, "/api/compliance").Body.String())
	require.JSONEq(t, `{"creators":false}`, request(apiKey, "/api/compliance").Body.String())
	request(session, "/api/compliance")
	require.Equal(t, 2, calls)
	a, _ := estatescope.New([]string{"a"})
	request(estatescope.With(session, a), "/api/compliance")
	request(session, "/api/compliance/frameworks")
	require.Equal(t, 4, calls)
	require.Equal(t, http.StatusInternalServerError, request(session, "/api/compliance?error").Code)
	require.Equal(t, http.StatusInternalServerError, request(session, "/api/compliance?error").Code)
	require.Equal(t, 6, calls)
}

func TestCachedReadDoesNotRetainOversizedResponse(t *testing.T) {
	cache := readcache.New[cachedResponse](time.Minute, 1)
	calls := 0
	large := strings.Repeat("x", maxCachedResponseBytes+1)
	h := cachedRead(cache, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(large))
	})
	for range 2 {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodGet, "/api/queue", nil))
		require.Equal(t, http.StatusOK, w.Code)
		require.Equal(t, large, w.Body.String())
	}
	require.Equal(t, 4, calls)
}

type suppressionRepo struct{ suppress.Repo }

func (suppressionRepo) Upsert(_ context.Context, s suppress.Suppression) (suppress.Suppression, error) {
	return s, nil
}

func seedCaches(t *testing.T, caches *readCaches) {
	t.Helper()
	for _, c := range []*readcache.Cache[cachedResponse]{caches.queue, caches.findings, caches.compliance, caches.cost} {
		_, err := c.GetOrLoad(context.Background(), "key", func(context.Context) (cachedResponse, error) {
			return cachedResponse{status: 201}, nil
		})
		require.NoError(t, err)
	}
}

func assertCacheStatus(t *testing.T, c *readcache.Cache[cachedResponse], want int) {
	t.Helper()
	value, err := c.GetOrLoad(context.Background(), "key", func(context.Context) (cachedResponse, error) {
		return cachedResponse{status: 202}, nil
	})
	require.NoError(t, err)
	require.Equal(t, want, value.status)
}

func TestInvalidationUsesAuthenticatedWriteRoutes(t *testing.T) {
	caches := newReadCaches()
	seedCaches(t, caches)
	h := Handlers{Auth: auth.NewHandler(nil), Asset: &asset.Handler{}, Explore: explore.NewHandler(explore.NewService(nil), okCypher{}),
		Suppress: suppress.NewHandler(suppress.NewService(suppressionRepo{}))}
	mux := newMuxWithReadCaches(h, caches)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/findings/f1/suppress", strings.NewReader("{}")))
	require.Equal(t, http.StatusUnauthorized, w.Code)
	for _, c := range []*readcache.Cache[cachedResponse]{caches.queue, caches.findings, caches.compliance, caches.cost} {
		assertCacheStatus(t, c, 201)
	}

	h.Auth = auth.NewHandlerBypass()
	mux = newMuxWithReadCaches(h, caches)
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"/api/graph/cypher", `{"query":"MATCH (n) RETURN n LIMIT 1"}`, http.StatusOK},
		{"/api/graph/cypher/validate", `{"query":"MATCH (n) RETURN n LIMIT 1"}`, http.StatusOK},
		{"/api/chat", `{}`, http.StatusServiceUnavailable},
		{"/api/assets/finding-counts", `{"ids":[]}`, http.StatusOK},
	} {
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)))
		require.Equal(t, tc.status, w.Code, tc.path)
		for _, c := range []*readcache.Cache[cachedResponse]{caches.queue, caches.findings, caches.compliance, caches.cost} {
			assertCacheStatus(t, c, 201)
		}
	}
	// An authenticated but invalid mutation must not evict either.
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/findings/f1/suppress", strings.NewReader("not json")))
	require.Equal(t, http.StatusBadRequest, w.Code)
	assertCacheStatus(t, caches.findings, 201)

	body := fmt.Sprintf(`{"reason":"test","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/findings/f1/suppress", strings.NewReader(body)))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	for _, c := range []*readcache.Cache[cachedResponse]{caches.queue, caches.findings, caches.compliance} {
		assertCacheStatus(t, c, 202)
	}
	assertCacheStatus(t, caches.cost, 201)
}

func TestResponseBufferCapAndHeadBypass(t *testing.T) {
	b := &responseBuffer{header: make(http.Header)}
	for range 16 {
		_, err := b.Write([]byte(strings.Repeat("x", maxCachedResponseBytes/16)))
		require.NoError(t, err)
		require.LessOrEqual(t, cap(b.body), maxCachedResponseBytes)
	}
	require.Len(t, b.body, maxCachedResponseBytes)
	_, err := b.Write([]byte("x"))
	require.NoError(t, err)
	require.True(t, b.overflow)
	require.Empty(t, b.body)
	_, err = b.Write([]byte("more"))
	require.NoError(t, err)
	require.Empty(t, b.body)

	cache := readcache.New[cachedResponse](time.Minute, 2)
	calls := 0
	h := cachedRead(cache, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("X-Method", r.Method)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("body"))
		}
	})
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodGet} {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(method, "/api/queue", nil))
		require.Equal(t, method, w.Header().Get("X-Method"))
		if method == http.MethodHead {
			require.Empty(t, w.Body.String())
		}
	}
	require.Equal(t, 2, calls)

	w := httptest.NewRecorder()
	noCacheReq := httptest.NewRequest(http.MethodGet, "/api/queue", nil)
	noCacheReq.Header.Set("Cache-Control", "no-cache")
	h(w, noCacheReq)
	require.Equal(t, 3, calls)
}
