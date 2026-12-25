package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func testSite() fstest.MapFS {
	js := strings.Repeat("export const x = 1;\n", 200)
	return fstest.MapFS{
		"index.html":                    &fstest.MapFile{Data: []byte(`<div id="root"></div>`)},
		"assets/index-abc123.js":        &fstest.MapFile{Data: []byte(js)},
		"assets/font-abc123.woff2":      &fstest.MapFile{Data: []byte("wOF2 binary")},
		"assets/tiny-abc123.css":        &fstest.MapFile{Data: []byte("a{}")},
		"forceLayout.worker-abc123.txt": &fstest.MapFile{Data: []byte("x")},
	}
}

func get(h http.Handler, target, acceptEncoding string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if acceptEncoding != "" {
		req.Header.Set("Accept-Encoding", acceptEncoding)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// A hashed asset is cached for good and sent gzipped to a client that takes
// gzip; the decompressed body is the file.
func TestHashedAssetsAreGzippedAndImmutable(t *testing.T) {
	site := testSite()
	h := spaHandler(site)

	rec := get(h, "/assets/index-abc123.js", "br, gzip;q=0.8")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, immutableCache, rec.Header().Get("Cache-Control"))
	require.Equal(t, "gzip", rec.Header().Get("Content-Encoding"))
	require.Equal(t, "Accept-Encoding", rec.Header().Get("Vary"))
	require.Equal(t, "text/javascript; charset=utf-8", rec.Header().Get("Content-Type"))
	require.Less(t, rec.Body.Len(), len(site["assets/index-abc123.js"].Data))
	zr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	require.NoError(t, err)
	plain, err := io.ReadAll(zr)
	require.NoError(t, err)
	require.Equal(t, site["assets/index-abc123.js"].Data, plain)

	// No gzip asked for, or gzip refused: the plain file, still immutable.
	for _, ae := range []string{"", "br", "gzip;q=0", "gzip; q=0.0"} {
		rec = get(h, "/assets/index-abc123.js", ae)
		require.Equal(t, http.StatusOK, rec.Code, ae)
		require.Empty(t, rec.Header().Get("Content-Encoding"), ae)
		require.Equal(t, site["assets/index-abc123.js"].Data, rec.Body.Bytes(), ae)
		require.Equal(t, immutableCache, rec.Header().Get("Cache-Control"), ae)
	}
}

// Fonts are compressed already, and a file gzip would grow is sent as is.
func TestIncompressibleAssetsAreSentAsIs(t *testing.T) {
	h := spaHandler(testSite())
	for _, p := range []string{"/assets/font-abc123.woff2", "/assets/tiny-abc123.css"} {
		rec := get(h, p, "gzip")
		require.Equal(t, http.StatusOK, rec.Code, p)
		require.Empty(t, rec.Header().Get("Content-Encoding"), p)
		require.Equal(t, immutableCache, rec.Header().Get("Cache-Control"), p)
	}
}

// index.html names the current hashes, so it is always revalidated, whether
// asked for at "/", by name or as a client route's fallback. A file outside
// assets/ is not hash-named, so it is not marked immutable.
func TestIndexIsRevalidated(t *testing.T) {
	h := spaHandler(testSite())
	for _, p := range []string{"/", "/index.html", "/investigate/findings"} {
		rec := get(h, p, "gzip")
		require.Equal(t, http.StatusOK, rec.Code, p)
		require.Equal(t, revalidate, rec.Header().Get("Cache-Control"), p)
		require.Contains(t, rec.Body.String(), `id="root"`, p)
	}
	rec := get(h, "/forceLayout.worker-abc123.txt", "gzip")
	require.NotEqual(t, immutableCache, rec.Header().Get("Cache-Control"))
}

// A chunk from a previous build is a 404, never index.html in its place, and
// the 404 is not cached for good.
func TestMissingAssetIs404(t *testing.T) {
	rec := get(spaHandler(testSite()), "/assets/index-gone999.js", "gzip")
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.NotContains(t, rec.Body.String(), `id="root"`)
	require.Equal(t, revalidate, rec.Header().Get("Cache-Control"))
}

// /assets and /assets/{id} are client routes (the asset inventory and an
// asset's page): only a real file under assets/ is served from there, and a
// missing name that is not a hashed bundle file is the SPA, not the 404.
func TestAssetsClientRoutesFallBackToSPA(t *testing.T) {
	h := spaHandler(testSite())
	for _, p := range []string{"/assets", "/assets/", "/assets/i-0123456789abcdef0", "/assets/example.internal", "/assets/arn:aws:s3:::example-bucket"} {
		rec := get(h, p, "gzip")
		require.Equal(t, http.StatusOK, rec.Code, p)
		require.Contains(t, rec.Body.String(), `id="root"`, p)
		require.Equal(t, revalidate, rec.Header().Get("Cache-Control"), p)
	}
	for _, p := range []string{"/assets/index-gone999.js", "/assets/style-Ab_9xYz1.css", "/assets/index-Ab_9xYz1.js.map", "/assets/font-Ab_9xYz1.woff2"} {
		rec := get(h, p, "gzip")
		require.Equal(t, http.StatusNotFound, rec.Code, p)
		require.NotContains(t, rec.Body.String(), `id="root"`, p)
	}
}
