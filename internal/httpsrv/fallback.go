package httpsrv

import (
	"net/http"

	"github.com/vulngraph/vulngraph/pkg/errs"
)

// apiFallbackPattern catches every /api/ request no specific route matched.
// Without it the SPA catch-all answers an unknown API path (or a known path
// with the wrong method) with index.html and a 200, which API clients then
// fail to parse as JSON.
const apiFallbackPattern = "/api/"

// wellKnownPattern catches every /.well-known/ request no specific route
// matched. A client probing for OAuth metadata on a deployment without MCP
// OAuth must read a 404, not the SPA's index.html as a metadata document.
const wellKnownPattern = "/.well-known/"

// catchAllPatterns are the fallbacks themselves: a probe landing on one of
// them means no real route serves the path under that method.
var catchAllPatterns = map[string]bool{apiFallbackPattern: true, wellKnownPattern: true, "/": true}

// probeMethods are the methods tried when deciding between 404 and 405.
var probeMethods = []string{
	http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete,
}

// apiFallback answers unmatched /api/ and /.well-known/ requests with RFC
// 9457 problems: 405 (with Allow) when the path is registered under other
// methods, 404 otherwise.
func apiFallback(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeUnmatched(mux, w, r)
	})
}

// spaFallback serves the SPA for GET and HEAD, the only methods a browser
// navigates with. Any other method reaching the catch-all matched no route
// (POST /oauth/register with MCP OAuth off), so it gets the same problem
// answer as an unmatched API path instead of index.html with a 200.
func spaFallback(mux *http.ServeMux, spa http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			spa.ServeHTTP(w, r)
			return
		}
		writeUnmatched(mux, w, r)
	})
}

func writeUnmatched(mux *http.ServeMux, w http.ResponseWriter, r *http.Request) {
	var allowed []string
	for _, m := range probeMethods {
		probe := r.Clone(r.Context())
		probe.Method = m
		if _, pattern := mux.Handler(probe); pattern != "" && !catchAllPatterns[pattern] {
			allowed = append(allowed, m)
		}
	}
	if len(allowed) > 0 {
		errs.WriteHTTPMethodNotAllowed(r.Context(), w, allowed)
		return
	}
	errs.WriteHTTPErrorCtx(r.Context(), w, "no such endpoint", http.StatusNotFound)
}
