package oci

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func TestSignedVCNPathEvidence(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cfg := map[string]string{"region": "eu-frankfurt-1", "compartment_id": "comp", "tenancy_id": "ten", "user_id": "user", "fingerprint": "aa:bb", "private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}
	provider, err := providerFor(cfg)
	require.NoError(t, err)
	for _, mode := range []string{"list", "group", "neither", "private", "disabled", "foreign", "denied", "repeat", "history"} {
		t.Run(mode, func(t *testing.T) {
			phase := mode
			vm, err := core.NewComputeClientWithConfigurationProvider(provider)
			require.NoError(t, err)
			net, err := core.NewVirtualNetworkClientWithConfigurationProvider(provider)
			require.NoError(t, err)
			const gw = "ocid1.internetgateway.oc1.test.gateway"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || !strings.HasPrefix(r.Header.Get("Authorization"), "Signature ") {
					t.Errorf("unsigned or unexpected method %s", r.Method)
				}
				w.Header().Set("Content-Type", "application/json")
				var body any
				switch strings.TrimPrefix(r.URL.Path, "/20160918/") {
				case "vnicAttachments":
					body = []any{map[string]string{"compartmentId": "comp", "instanceId": "vm", "vnicId": "vnic", "lifecycleState": "ATTACHED"}}
				case "vnics/vnic":
					ip := "203.0.113.21"
					if mode == "private" {
						ip = ""
					}
					body = map[string]any{"id": "vnic", "lifecycleState": "AVAILABLE", "publicIp": ip, "subnetId": "sub", "nsgIds": []string{"group"}}
				case "subnets/sub":
					body = map[string]any{"id": "sub", "vcnId": "vcn", "routeTableId": "rt", "securityListIds": []string{"list"}, "lifecycleState": "AVAILABLE"}
				case "routeTables/rt":
					vcn := "vcn"
					if mode == "foreign" {
						vcn = "other"
					}
					target := gw
					if phase == "missing-route-target" {
						target = ""
					}
					body = map[string]any{"id": "rt", "vcnId": vcn, "lifecycleState": "AVAILABLE", "routeRules": []any{map[string]string{"destination": "0.0.0.0/0", "networkEntityId": target, "destinationType": "CIDR_BLOCK"}}}
				case "internetGateways/" + gw:
					body = map[string]any{"id": gw, "vcnId": "vcn", "isEnabled": mode != "disabled", "lifecycleState": "AVAILABLE"}
				case "securityLists/list":
					rules := []any{}
					if mode == "list" {
						rules = append(rules, map[string]string{"protocol": "6", "sourceType": "CIDR_BLOCK", "source": "0.0.0.0/0"})
					}
					body = map[string]any{"id": "list", "vcnId": "vcn", "lifecycleState": "AVAILABLE", "ingressSecurityRules": rules}
				case "networkSecurityGroups/group/securityRules":
					if mode == "denied" {
						w.WriteHeader(403)
						body = map[string]string{"code": "NotAuthorized", "message": "denied"}
						break
					}
					rules := []any{}
					if r.URL.Query().Get("page") == "" || mode == "repeat" {
						w.Header().Set("opc-next-page", "next")
					} else if phase == "missing-source-type" || phase == "unknown-source-type" {
						rule := map[string]string{"direction": "INGRESS", "protocol": "6", "source": "0.0.0.0/0"}
						if phase == "unknown-source-type" {
							rule["sourceType"] = "FUTURE_SELECTOR"
						}
						rules = append(rules, rule)
					} else if phase == "group" {
						rules = append(rules, map[string]any{"direction": "INGRESS", "protocol": "6", "source": "0.0.0.0/0", "sourceType": "CIDR_BLOCK", "isValid": true})
					}
					body = rules
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(404)
				}
				_ = json.NewEncoder(w).Encode(body)
			}))
			defer srv.Close()
			vm.Host, net.Host = srv.URL, srv.URL
			vm.HTTPClient, net.HTTPClient = srv.Client(), srv.Client()
			res := collect.Result{Assets: []asset.Asset{{ID: "vm", Type: "oci_instance", Metadata: map[string]string{}}}}
			if mode == "history" {
				exposed := false
				for _, step := range []string{"group", "missing-source-type", "unknown-source-type", "missing-route-target", "neither"} {
					phase = step
					res.Assets[0].Metadata = map[string]string{}
					err := observeNetwork(t.Context(), cfg, vm, net, &res)
					if step != "group" && step != "neither" {
						require.Error(t, err, step)
					} else {
						require.NoError(t, err, step)
					}
					graph := correlate.NewGraph(res.Assets)
					rule := correlate.InternetReachability{}
					if len(rule.Correlate(graph)) > 0 {
						exposed = true
					}
					if slices.Contains(slices.Collect(rule.Withdrawals(graph)), "vm") {
						exposed = false
					}
					require.Equal(t, step != "neither", exposed, step)
				}
				return
			}
			err = observeNetwork(t.Context(), cfg, vm, net, &res)
			if mode == "foreign" || mode == "denied" || mode == "repeat" {
				require.Error(t, err)
				require.Empty(t, res.Assets[0].Metadata)
				return
			}
			require.NoError(t, err)
			edges := (correlate.InternetReachability{}).Correlate(correlate.NewGraph(res.Assets))
			if mode == "group" || mode == "list" {
				require.Len(t, edges, 1)
				require.Equal(t, "possible", edges[0].Properties["public_access"])
				require.Contains(t, res.Assets[0].Metadata["oci_public_ipv4_paths"], mode)
			} else {
				require.Empty(t, edges)
			}
		})
	}
}
