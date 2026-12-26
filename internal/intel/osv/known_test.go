package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// Known asks by name alone, never at a version, and a package is known when
// its first page names any advisory.
func TestClient_Known(t *testing.T) {
	kernel := Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-aws-7.0", Version: "7.0.0-1021.22~24.04.1"}
	unknown := Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-aws-9.9", Version: "9.9.0-1.1~24.04.1"}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []map[string]any `json:"queries"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		fmt.Fprint(w, `{"results":[`)
		for i, q := range body.Queries {
			require.NotContains(t, q, "version", "a name-only query names no version")
			if i > 0 {
				fmt.Fprint(w, ",")
			}
			if q["package"].(map[string]any)["name"] == kernel.Name {
				fmt.Fprint(w, `{"vulns":[{"id":"UBUNTU-CVE-2026-0001"}],"next_page_token":"more"}`)
				continue
			}
			fmt.Fprint(w, `{"vulns":[]}`)
		}
		fmt.Fprint(w, `]}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	got, err := newTestClient(srv).Known(context.Background(), []Package{kernel, unknown})
	require.NoError(t, err)
	require.Equal(t, map[Package]bool{kernel: true}, got)
}

func TestClient_KnownFailsOnAServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	_, err := newTestClient(srv).Known(context.Background(), []Package{{Ecosystem: "Ubuntu:24.04:LTS", Name: "x"}})
	require.Error(t, err)
}
