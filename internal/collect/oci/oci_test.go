package oci

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oracle/oci-go-sdk/v65/containerengine"
	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/oracle/oci-go-sdk/v65/identity"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// Use Oracle's production request signer, serializers, SDK paths and pagination headers.
func TestSignedSDKBucketReads(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cfg := map[string]string{"tenancy_id": "tenant", "user_id": "user", "region": "eu-frankfurt-1", "compartment_id": "comp", "namespace": "testns", "fingerprint": "aa:bb", "private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}
	for _, mode := range []string{"pages", "empty", "namespace", "null", "forbidden", "scope", "detail-scope", "duplicate", "loop", "absent-access"} {
		t.Run(mode, func(t *testing.T) {
			c, err := clientFor(cfg, nil)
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
					data["versioning"] = "Disabled"
					if name == "one" {
						data["publicAccessType"] = "ObjectReadWithoutList"
						data["kmsKeyId"] = "ocid1.key.oc1..cmk"
						data["versioning"] = "Enabled"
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
				require.Equal(t, "true", res.Assets[0].Metadata["kms_key_configured"])
				require.Equal(t, "false", res.Assets[1].Metadata["kms_key_configured"])
				require.Equal(t, "Enabled", res.Assets[0].Metadata["versioning"])
				require.Equal(t, "Disabled", res.Assets[1].Metadata["versioning"])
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

func TestComputeAndOKERegionalInventory(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cfg := map[string]string{"region": "eu-frankfurt-1", "compartment_id": "comp", "tenancy_id": "tenant", "user_id": "user", "fingerprint": "aa:bb", "private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}
	p, err := providerFor(cfg)
	require.NoError(t, err)
	for _, mode := range []string{"complete", "empty", "denied", "foreign", "loop", "unknown", "null", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			vm, err := core.NewComputeClientWithConfigurationProvider(p)
			require.NoError(t, err)
			oke, err := containerengine.NewContainerEngineClientWithConfigurationProvider(p)
			require.NoError(t, err)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || !strings.Contains(r.Header.Get("Authorization"), "tenant/user/aa:bb") || r.URL.Query().Get("compartmentId") != "comp" {
					t.Error("wrong request scope or signer")
				}
				w.Header().Set("Content-Type", "application/json")
				second := r.URL.Query().Get("page") == "cursor"
				if !second && mode != "empty" {
					w.Header().Set("opc-next-page", "cursor")
				}
				row := map[string]any{"compartmentId": "comp"}
				switch {
				case strings.HasSuffix(r.URL.Path, "/instances"):
					row["id"], row["lifecycleState"], row["displayName"] = "vm", "STOPPED", "web"
					if second {
						row["id"], row["lifecycleState"] = "gone", "TERMINATED"
					}
				case strings.HasSuffix(r.URL.Path, "/clusters"):
					row["id"], row["name"], row["lifecycleState"] = "oke", "cluster", "ACTIVE"
					if second {
						row["id"] = "oke2"
						row["endpointConfig"] = map[string]bool{"isPublicIpEnabled": false}
						switch mode {
						case "denied":
							w.WriteHeader(403)
							_, _ = w.Write([]byte(`{"code":"NotAuthorized","message":"denied"}`))
							return
						case "foreign":
							row["compartmentId"] = "sibling"
						case "loop":
							w.Header().Set("opc-next-page", "cursor")
						case "unknown":
							row["lifecycleState"] = "NEW_UNRECOGNIZED"
						case "duplicate":
							row["id"] = "oke"
						case "null":
							_, _ = w.Write([]byte("null"))
							return
						}
					}
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
				if mode == "empty" {
					_, _ = w.Write([]byte("[]"))
					return
				}
				_ = json.NewEncoder(w).Encode([]any{row})
			}))
			defer srv.Close()
			vm.Host, oke.Host = srv.URL, srv.URL
			vm.HTTPClient, oke.HTTPClient = srv.Client(), srv.Client()
			res, err := collectRegional(context.Background(), cfg, vm, oke, collect.Result{})
			require.NoError(t, err)
			require.Empty(t, res.CompletedEnumerations)
			switch mode {
			case "empty":
				require.False(t, res.Partial)
				require.Empty(t, res.Assets)
			case "complete":
				require.False(t, res.Partial)
				require.Len(t, res.Assets, 3)
				require.Equal(t, "oci_instance", res.Assets[0].Type)
				require.Equal(t, "STOPPED", res.Assets[0].Metadata["lifecycle_state"])
				require.Equal(t, []collect.TerminalAsset{{ID: "gone", AssetType: "oci_instance", Region: "eu-frankfurt-1"}}, res.OCITerminal)
				require.Equal(t, "oci_oke_cluster", res.Assets[1].Type)
				require.NotContains(t, res.Assets[1].Metadata, "endpoint_public_ip_enabled")
				require.Equal(t, "false", res.Assets[2].Metadata["endpoint_public_ip_enabled"])
				for _, a := range res.Assets {
					require.Equal(t, "tenant", a.AccountID)
					require.Equal(t, "eu-frankfurt-1", a.Region)
					require.Equal(t, "comp", a.Metadata["compartment_id"])
				}
			default:
				require.True(t, res.Partial)
				require.Len(t, res.Assets, 1)
				require.Equal(t, "vm", res.Assets[0].ID)
			}
		})
	}
}

func TestTenancyDiscovery(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cfg := map[string]string{"tenancy_id": "tenant", "user_id": "user", "region": "eu-frankfurt-1", "fingerprint": "aa:bb", "private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}
	p, err := providerFor(cfg)
	require.NoError(t, err)
	for _, mode := range []string{"complete", "repeat", "denied"} {
		t.Run(mode, func(t *testing.T) {
			c, err := identity.NewIdentityClientWithConfigurationProvider(p)
			require.NoError(t, err)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Header.Get("Authorization") == "" {
					t.Error("unsigned request")
				}
				switch {
				case strings.HasSuffix(r.URL.Path, "/tenant/regionSubscriptions"):
					_, _ = w.Write([]byte(`[{"regionName":"eu-frankfurt-1","status":"READY"},{"regionName":"us-ashburn-1","status":"IN_PROGRESS"}]`))
				case strings.HasSuffix(r.URL.Path, "/compartments"):
					q := r.URL.Query()
					if q.Get("compartmentId") != "tenant" || q.Get("compartmentIdInSubtree") != "true" || q.Get("lifecycleState") != "ACTIVE" || q.Get("accessLevel") != "ANY" {
						t.Errorf("bad scope %s", r.URL.RawQuery)
					}
					if q.Get("page") == "" {
						w.Header().Set("opc-next-page", "next")
						_, _ = w.Write([]byte(`[{"id":"child","lifecycleState":"ACTIVE"}]`))
						return
					}
					if mode == "denied" {
						w.WriteHeader(403)
						return
					}
					if mode == "repeat" {
						w.Header().Set("opc-next-page", "next")
					}
					_, _ = w.Write([]byte(`[{"id":"grandchild","lifecycleState":"ACTIVE"}]`))
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
			}))
			defer srv.Close()
			c.Host = srv.URL
			c.HTTPClient = srv.Client()
			regions, compartments, err := discover(context.Background(), c, "tenant")
			if mode != "complete" {
				require.Error(t, err)
				require.Empty(t, compartments)
				return
			}
			require.NoError(t, err)
			require.Equal(t, []string{"eu-frankfurt-1"}, regions)
			require.Equal(t, []string{"tenant", "child", "grandchild"}, compartments)
		})
	}
}

func TestTenancyReadScopesIsolatesDeniedCompartment(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	cfg := map[string]string{"region": "home", "compartment_id": "tenant"}
	r, err := readScopes(context.Background(), cfg, []string{"east", "west"}, []string{"A", "B"}, func(_ context.Context, c map[string]string) (collect.Result, error) {
		key := c["region"] + "/" + c["compartment_id"]
		mu.Lock()
		calls = append(calls, key)
		mu.Unlock()
		if key == "east/B" {
			return collect.Result{}, fmt.Errorf("denied")
		}
		return collect.Result{Assets: []asset.Asset{{ID: key}}}, nil
	})
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.ElementsMatch(t, []string{"east/A", "east/B", "west/A", "west/B"}, calls)
	// Scopes are read concurrently and merged in scope order.
	ids := make([]string, 0, len(r.Assets))
	for _, a := range r.Assets {
		ids = append(ids, a.ID)
	}
	require.Equal(t, []string{"east/A", "west/A", "west/B"}, ids)
	require.Equal(t, "tenant", cfg["compartment_id"])
}

// Scopes are read at most scopeConcurrency at a time, and a read that panics
// is one incomplete scope, not a crashed sync.
func TestTenancyReadScopesBoundsConcurrencyAndSurvivesAPanic(t *testing.T) {
	var running, peak atomic.Int32
	compartments := make([]string, 20)
	for i := range compartments {
		compartments[i] = fmt.Sprintf("c%02d", i)
	}
	r, err := readScopes(context.Background(), map[string]string{}, []string{"east"}, compartments, func(_ context.Context, c map[string]string) (collect.Result, error) {
		now := running.Add(1)
		defer running.Add(-1)
		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		if c["compartment_id"] == "c07" {
			panic("boom")
		}
		return collect.Result{Assets: []asset.Asset{{ID: c["compartment_id"]}}}, nil
	})
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Len(t, r.Assets, 19)
	require.LessOrEqual(t, peak.Load(), int32(scopeConcurrency))
	require.Greater(t, peak.Load(), int32(1))
}

func TestTenancyReadScopesStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	_, err := readScopes(ctx, map[string]string{}, []string{"east"}, []string{"A", "B", "C"}, func(context.Context, map[string]string) (collect.Result, error) {
		cancel()
		return collect.Result{}, nil
	})
	require.ErrorIs(t, err, context.Canceled)
}
