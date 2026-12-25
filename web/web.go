// Package web embeds the built frontend (frontend/ → web/dist via vite) and
// serves it as a single-page app: any non-API path that isn't a real asset
// falls back to index.html so client-side routing works. If the frontend has
// not been built (only .gitkeep present), it degrades to a clear message —
// `go build` always works, the API runs regardless.
package web

import (
	"bytes"
	"compress/gzip"
	"embed"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed all:dist
var dist embed.FS

// Handler serves the embedded SPA. Mount it as the catch-all ("/").
func Handler() http.Handler {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		return notBuilt()
	}
	return spaHandler(sub)
}

// Vite names every file under assets/ by its content hash, so a browser may
// keep one for good; index.html names the current hashes, so it is always
// revalidated.
const (
	immutableCache = "public, max-age=31536000, immutable"
	revalidate     = "no-cache"
)

// hashedAsset is the shape of a file Vite writes under assets/: a name, a
// content hash and a static-file extension. Only a missing path of that shape
// is a stale chunk; any other path under /assets is a client route (the asset
// inventory, an asset's page) and gets the SPA.
var hashedAsset = regexp.MustCompile(`^assets/[^/]+-[A-Za-z0-9_-]{6,}\.(?:js|mjs|css|woff2?|ttf|otf|svg|png|jpe?g|gif|webp|avif|ico|wasm|json)(?:\.map)?$`)

// compressible are the text asset types worth gzipping; fonts (woff2) and
// images are compressed already.
var compressible = map[string]bool{".js": true, ".css": true, ".json": true, ".svg": true, ".map": true}

// spaHandler serves the SPA rooted at sub, or the not-built 503 when sub has
// no index.html.
func spaHandler(sub fs.FS) http.Handler {
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return notBuilt()
	}
	fileServer := http.FileServer(http.FS(sub))
	gz := gzipAssets(sub)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Serve the asset if it exists; otherwise hand index.html to the SPA
		// router (but never swallow API paths — those are routed before this).
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" && p != "index.html" {
			if info, err := fs.Stat(sub, p); err == nil && !info.IsDir() {
				if strings.HasPrefix(p, "assets/") {
					w.Header().Set("Cache-Control", immutableCache)
					if body, ok := gz[p]; ok {
						w.Header().Add("Vary", "Accept-Encoding")
						if acceptsGzip(r) {
							serveGzip(w, r, p, body)
							return
						}
					}
				}
				fileServer.ServeHTTP(w, r)
				return
			}
			// A missing hashed asset (a chunk from a previous build) is a 404,
			// so it fails as missing, which the app answers with one reload,
			// rather than as index.html served in a script's place.
			if hashedAsset.MatchString(p) {
				w.Header().Set("Cache-Control", revalidate)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("asset not found\n"))
				return
			}
		}
		w.Header().Set("Cache-Control", revalidate)
		r.URL.Path = "/"
		fileServer.ServeHTTP(w, r)
	})
}

// gzipAssets compresses every compressible file under assets/ once, at
// startup: the embedded files never change, so no request pays for it. A file
// that does not shrink is left out and served as is.
func gzipAssets(sub fs.FS) map[string][]byte {
	out := map[string][]byte{}
	_ = fs.WalkDir(sub, "assets", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !compressible[path.Ext(p)] {
			return nil
		}
		raw, err := fs.ReadFile(sub, p)
		if err != nil {
			return nil
		}
		var buf bytes.Buffer
		zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if err != nil {
			return nil
		}
		if _, err := zw.Write(raw); err != nil {
			return nil
		}
		if err := zw.Close(); err != nil {
			return nil
		}
		if buf.Len() < len(raw) {
			out[p] = buf.Bytes()
		}
		return nil
	})
	return out
}

// acceptsGzip reports whether the request lists gzip without refusing it
// (q=0).
func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
			continue
		}
		name, value, ok := strings.Cut(strings.TrimSpace(params), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "q") {
			return true
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		return err == nil && q > 0
	}
	return false
}

// serveGzip writes the precompressed body. ServeContent still answers ranges
// and conditional requests; its type comes from the original file's name.
func serveGzip(w http.ResponseWriter, r *http.Request, name string, body []byte) {
	w.Header().Set("Content-Encoding", "gzip")
	if ct := contentType(name); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
}

func contentType(name string) string {
	switch path.Ext(name) {
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json", ".map":
		return "application/json"
	case ".svg":
		return "image/svg+xml"
	}
	return ""
}

func notBuilt() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("frontend not built: the web UI is not in this binary. Run the server from the container image (ghcr.io/vulngraph/vulngraph), or build it from source (cd frontend && bun run build).\n"))
	})
}
