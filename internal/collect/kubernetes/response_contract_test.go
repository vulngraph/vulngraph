package kubernetes

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

func TestResponseContractCertificateListRejectsUnobservedItems(t *testing.T) {
	for _, tc := range []struct {
		name, items string
		invalid     bool
	}{
		{"valid_empty", `,"items":[]`, false},
		{"missing", ``, true},
		{"null", `,"items":null`, true},
		{"missing_identity", `,"items":[{"apiVersion":"cert-manager.io/v1","kind":"Certificate"}]`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"apiVersion":"cert-manager.io/v1","kind":"CertificateList","metadata":{"resourceVersion":"123"}` + tc.items + `}`))
			}))
			defer srv.Close()
			dyn, err := newDynamicClient(&rest.Config{Host: srv.URL})
			require.NoError(t, err)
			_, _, err = collectCertManagerCerts(t.Context(), dyn, "cluster", time.Now())
			if tc.invalid {
				require.Error(t, err, "missing list content or identity is not a complete inventory")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestResponseContractDynamicPagination(t *testing.T) {
	for _, mode := range []string{"complete", "forbidden", "server_error", "snapshot_changed", "repeated_token"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				name, next, version := "first", "next", "123"
				if req.URL.Query().Get("continue") != "" {
					name, next = "second", ""
					switch mode {
					case "forbidden":
						w.WriteHeader(http.StatusForbidden)
						return
					case "server_error":
						w.WriteHeader(http.StatusInternalServerError)
						return
					case "snapshot_changed":
						version = "124"
					case "repeated_token":
						next = "next"
					}
				}
				_, _ = fmt.Fprintf(w, `{"apiVersion":"cert-manager.io/v1","kind":"CertificateList","metadata":{"resourceVersion":%q,"continue":%q},"items":[{"apiVersion":"cert-manager.io/v1","kind":"Certificate","metadata":{"name":%q,"namespace":"app"}}]}`, version, next, name)
			}))
			defer srv.Close()
			dyn, err := newDynamicClient(&rest.Config{Host: srv.URL})
			require.NoError(t, err)
			assets, _, err := collectCertManagerCerts(t.Context(), dyn, "cluster", time.Now())
			if mode == "complete" {
				require.NoError(t, err)
				require.Len(t, assets, 2)
			} else {
				require.Error(t, err)
				require.Empty(t, assets)
			}
			items, err := (&realK8s{dyn: dyn}).ListCustomResources(t.Context(), certGVR)
			if mode == "complete" {
				require.NoError(t, err)
				require.Len(t, items, 2)
			} else {
				require.Error(t, err)
				require.Empty(t, items)
			}
		})
	}
}
