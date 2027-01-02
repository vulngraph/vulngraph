package httpsrv

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/compliance"
	"github.com/vulngraph/vulngraph/internal/readcache"
	"github.com/vulngraph/vulngraph/pkg/errs"
)

const maxCachedResponseBytes = 4 << 20

type cachedResponse struct {
	header http.Header
	status int
	body   []byte
}

type readCaches struct {
	queue, compliance, findings, cost *readcache.Cache[cachedResponse]
}

func newReadCaches() *readCaches {
	return &readCaches{
		queue:      readcache.New[cachedResponse](45*time.Second, 64),
		compliance: readcache.New[cachedResponse](45*time.Second, 64),
		findings:   readcache.New[cachedResponse](30*time.Second, 64),
		cost:       readcache.New[cachedResponse](60*time.Second, 64),
	}
}

type responseBuffer struct {
	header   http.Header
	status   int
	body     []byte
	overflow bool
}

func (b *responseBuffer) Header() http.Header { return b.header }
func (b *responseBuffer) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}
func (b *responseBuffer) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.WriteHeader(http.StatusOK)
	}
	if b.overflow || len(p) > maxCachedResponseBytes-len(b.body) {
		b.overflow = true
		b.body = nil
		return len(p), nil
	}
	needed := len(b.body) + len(p)
	if needed > cap(b.body) {
		capacity := max(needed, min(maxCachedResponseBytes, 2*cap(b.body)))
		body := make([]byte, len(b.body), capacity)
		copy(body, b.body)
		b.body = body
	}
	b.body = append(b.body, p...)
	return len(p), nil
}

var errUncacheable = errors.New("readcache: response is not cacheable")
var errResponseTooLarge = errors.New("readcache: response is too large")

func bypassesReadCache(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return true
	}
	cc := strings.ToLower(r.Header.Get("Cache-Control"))
	return strings.Contains(cc, "no-cache") || strings.Contains(cc, "no-store")
}

func cachedRead(cache *readcache.Cache[cachedResponse], next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if bypassesReadCache(r) {
			next(w, r)
			return
		}
		ctx := r.Context()
		key := readcache.ScopeKey(ctx, r.URL.Path, r.URL.RawQuery, "creators="+strconv.FormatBool(compliance.ShowCreators(ctx)))
		response, err := cache.GetOrLoad(ctx, key, func(ctx context.Context) (cachedResponse, error) {
			b := &responseBuffer{header: make(http.Header)}
			next(b, r.WithContext(ctx))
			if b.status == 0 {
				b.status = http.StatusOK
			}
			if err := ctx.Err(); err != nil {
				return cachedResponse{}, err
			}
			if b.overflow {
				return cachedResponse{}, errResponseTooLarge
			}
			response := cachedResponse{header: b.header, status: b.status, body: b.body}
			if b.status != http.StatusOK {
				return response, errUncacheable
			}
			return response, nil
		})
		if errors.Is(err, errResponseTooLarge) {
			if ctx.Err() == nil {
				next(w, r)
			}
			return
		}
		if err != nil && !errors.Is(err, errUncacheable) {
			if ctx.Err() == nil {
				errs.WriteHTTPError(w, errs.Internal("failed to load response"))
			}
			return
		}
		for k, values := range response.header {
			w.Header()[k] = append([]string(nil), values...)
		}
		w.WriteHeader(response.status)
		_, _ = w.Write(response.body)
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Invalidate only after a successful write; this also detaches any in-flight reads.
func invalidateAfter(next http.HandlerFunc, caches ...*readcache.Cache[cachedResponse]) http.HandlerFunc {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tracked := &statusWriter{ResponseWriter: w}
		next(tracked, r)
		if tracked.status < http.StatusBadRequest {
			for _, cache := range caches {
				cache.Invalidate()
			}
		}
	})
}
