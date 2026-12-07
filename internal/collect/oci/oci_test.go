package oci

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// Use Oracle's production request signer, serializers, SDK paths and pagination headers.
func TestSignedSDKBucketReads(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cfg := map[string]string{"tenancy_id": "tenant", "user_id": "user", "region": "eu-frankfurt-1", "compartment_id": "comp", "namespace": "testns", "fingerprint": "aa:bb", "private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}
	for _, mode := range []string{"pages", "empty", "namespace", "null", "forbidden", "scope", "detail-scope", "duplicate", "loop", "absent-access"} {
		t.Run(mode, func(t *testing.T) {
			c, err := clientFor(cfg)
			require.NoError(t, err)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || !strings.Contains(r.Header.Get("Authorization"), `keyId="tenant/user/aa:bb"`) {
					t.Errorf("unexpected method or missing OCI signature")
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				row := func(name string) map[string]string {
					return map[string]string{"name": name, "namespace": "testns", "compartmentId": "comp"}
				}
				var value any
				switch r.URL.Path {
				case "/n", "/n/":
					value = "testns"
					if mode == "namespace" {
						value = "foreign"
					}
				case "/n/testns/b/", "/n/testns/b":
					if r.URL.Query().Get("compartmentId") != "comp" {
						t.Error("wrong SDK compartment filter")
					}
					name := "one"
					if r.URL.Query().Get("page") == "cursor" {
						name = "two"
					} else {
						w.Header().Set("opc-next-page", "cursor")
					}
					if mode == "loop" {
						name = "two"
						if r.URL.Query().Get("page") == "" {
							name = "one"
						}
						w.Header().Set("opc-next-page", "cursor")
					}
					if mode == "duplicate" {
						name = "one"
					}
					data := row(name)
					if mode == "scope" {
						data["compartmentId"] = "foreign"
					}
					value = []map[string]string{data}
					if mode == "empty" || mode == "null" {
						w.Header().Del("opc-next-page")
						value = []map[string]string{}
						if mode == "null" {
							value = nil
						}
					}
				case "/n/testns/b/one", "/n/testns/b/two":
					name := strings.TrimPrefix(r.URL.Path, "/n/testns/b/")
					if name == "two" && mode == "forbidden" {
						w.WriteHeader(http.StatusForbidden)
						_, _ = w.Write([]byte(`{"code":"NotAuthorized","message":"denied"}`))
						return
					}
					data := row(name)
					data["id"] = "ocid1.bucket.oc1.region." + name
					data["publicAccessType"] = "NoPublicAccess"
					if name == "one" {
						data["publicAccessType"] = "ObjectReadWithoutList"
					}
					if mode == "absent-access" {
						delete(data, "publicAccessType")
					}
					if mode == "detail-scope" {
						data["compartmentId"] = "foreign"
					}
					value = data
				default:
					t.Errorf("unexpected SDK path %s", r.URL.Path)
					w.WriteHeader(404)
					return
				}
				_ = json.NewEncoder(w).Encode(value)
			}))
			defer srv.Close()
			c.Host = srv.URL
			c.HTTPClient = srv.Client()
			res, err := readBuckets(context.Background(), c, cfg)
			switch mode {
			case "pages":
				require.NoError(t, err)
				require.Len(t, res.Assets, 2)
				check, ok := checks.Default().ByID("oci-bucket-public-read")
				require.True(t, ok)
				require.True(t, check.Violates(res.Assets[0]))
				require.False(t, check.Violates(res.Assets[1]))
				require.Equal(t, "ocid1.bucket.oc1.region.one", res.Assets[0].ID)
				require.Equal(t, "ObjectReadWithoutList", res.Assets[0].Metadata["public_access_type"])
				require.Equal(t, "NoPublicAccess", res.Assets[1].Metadata["public_access_type"])
			case "empty":
				require.NoError(t, err)
				require.Empty(t, res.Assets)
			default:
				require.Error(t, err)
				require.Empty(t, res.Assets)
			}
		})
	}
}
