package httpsrv

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/readcache"
)

func TestGzipNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name, accept, contentType, encoding string
		compressed, vary                    bool
	}{
		{"json", "gzip", "application/json", "", true, true},
		{"identity", "", "application/json", "", false, true},
		{"refused", "gzip;q=0", "application/json", "", false, true},
		{"image", "gzip", "image/png", "", false, false},
		{"already encoded", "gzip", "text/javascript", "gzip", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := withGzip(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				_, _ = w.Write([]byte("hello"))
			}))
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("Accept-Encoding", tc.accept)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			require.Equal(t, tc.vary, strings.Contains(w.Header().Get("Vary"), "Accept-Encoding"))
			if tc.compressed {
				require.Equal(t, "gzip", w.Header().Get("Content-Encoding"))
				zr, err := gzip.NewReader(w.Body)
				require.NoError(t, err)
				body, err := io.ReadAll(zr)
				require.NoError(t, err)
				require.NoError(t, zr.Close())
				require.Equal(t, "hello", string(body))
			} else {
				require.Equal(t, "hello", w.Body.String())
			}
		})
	}
}

func TestGzipOutsideReadCache(t *testing.T) {
	cache := readcache.New[cachedResponse](time.Minute, 8)
	calls := 0
	h := withGzip(http.HandlerFunc(cachedRead(cache, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})))
	r := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	require.Equal(t, "gzip", w.Header().Get("Content-Encoding"))
	zr, err := gzip.NewReader(w.Body)
	require.NoError(t, err)
	body, err := io.ReadAll(zr)
	require.NoError(t, err)
	require.NoError(t, zr.Close())
	require.Equal(t, `{"ok":true}`, string(body))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/test", nil))
	require.Empty(t, w.Header().Get("Content-Encoding"))
	require.Equal(t, `{"ok":true}`, w.Body.String())
	require.Equal(t, 1, calls)
}

func TestGzipStreamingAndUpgrade(t *testing.T) {
	for _, path := range []string{"/api/chat", "/events", "/upgrade"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.Header.Set("Accept-Encoding", "gzip")
			if path == "/events" {
				r.Header.Set("Accept", "text/event-stream")
			}
			if path == "/upgrade" {
				r.Header.Set("Upgrade", "websocket")
			}
			h := withGzip(http.HandlerFunc(func(got http.ResponseWriter, _ *http.Request) {
				require.Same(t, w, got)
				got.Header().Set("Content-Type", "text/event-stream")
				_, _ = got.Write([]byte("data: hi\n\n"))
				require.NoError(t, http.NewResponseController(got).Flush())
			}))
			h.ServeHTTP(w, r)
			require.Empty(t, w.Header().Get("Content-Encoding"))
			require.True(t, w.Flushed)
		})
	}
}

func TestThemeBootCache(t *testing.T) {
	h := withThemeBootCache(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/theme-boot.js" {
			w.Header().Set("Content-Type", "text/javascript")
		}
		_, _ = w.Write([]byte("ok"))
	}))
	for _, path := range []string{"/theme-boot.js", "/other"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if path == "/theme-boot.js" {
			require.Equal(t, "public, max-age=86400", w.Header().Get("Cache-Control"))
		} else {
			require.Empty(t, w.Header().Get("Cache-Control"))
		}
	}
}
