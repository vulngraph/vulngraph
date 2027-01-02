package httpsrv

import (
	"compress/gzip"
	"net/http"
	"strconv"
	"strings"
)

func acceptsResponseGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		fields := strings.Split(part, ";")
		if !strings.EqualFold(strings.TrimSpace(fields[0]), "gzip") {
			continue
		}
		for _, field := range fields[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(field), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				return err == nil && q > 0 && q <= 1
			}
		}
		return true
	}
	return false
}

func compressibleResponse(contentType string) bool {
	typ, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	switch strings.TrimSpace(typ) {
	case "application/json", "text/html", "text/css", "application/javascript", "text/javascript", "image/svg+xml", "text/plain":
		return true
	}
	return false
}

func addEncodingVary(h http.Header) {
	for _, line := range h.Values("Vary") {
		for _, field := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(field), "Accept-Encoding") || strings.TrimSpace(field) == "*" {
				return
			}
		}
	}
	h.Add("Vary", "Accept-Encoding")
}

func withGzip(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Known streaming and upgraded connections keep the original writer.
		if r.URL.Path == "/api/chat" || r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream") {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipResponse{ResponseWriter: w, compress: acceptsResponseGzip(r.Header.Get("Accept-Encoding")) && r.Method != http.MethodHead && r.Header.Get("Range") == ""}
		defer func() {
			if gw.writer != nil {
				_ = gw.writer.Close()
			}
		}()
		next.ServeHTTP(gw, r)
	})
}

type gzipResponse struct {
	http.ResponseWriter
	writer                *gzip.Writer
	compress, wroteHeader bool
}

func (w *gzipResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *gzipResponse) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.wroteHeader = true
	h := w.Header()
	if compressibleResponse(h.Get("Content-Type")) {
		addEncodingVary(h)
		if w.compress && h.Get("Content-Encoding") == "" && status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified && status != http.StatusPartialContent {
			h.Set("Content-Encoding", "gzip")
			h.Del("Content-Length")
			h.Del("ETag")
			w.writer = gzip.NewWriter(w.ResponseWriter)
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *gzipResponse) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		if w.Header().Get("Content-Type") == "" && len(p) > 0 {
			w.Header().Set("Content-Type", http.DetectContentType(p))
		}
		w.WriteHeader(http.StatusOK)
	}
	if w.writer != nil {
		return w.writer.Write(p)
	}
	return w.ResponseWriter.Write(p)
}

func (w *gzipResponse) Flush() {
	_ = w.FlushError()
}

func (w *gzipResponse) FlushError() error {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.writer != nil {
		if err := w.writer.Flush(); err != nil {
			return err
		}
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func withThemeBootCache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/theme-boot.js" {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(&themeBootResponse{ResponseWriter: w}, r)
	})
}

type themeBootResponse struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *themeBootResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *themeBootResponse) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	if status == http.StatusOK && compressibleResponse(w.Header().Get("Content-Type")) && strings.Contains(strings.ToLower(w.Header().Get("Content-Type")), "javascript") {
		w.Header().Set("Cache-Control", "public, max-age=86400")
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *themeBootResponse) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}
