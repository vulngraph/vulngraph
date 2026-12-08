package gcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/collect"
	compute "google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
)

func TestEffectiveSharedNetworkPoliciesThroughCorrelation(t *testing.T) {
	for _, tc := range []struct {
		name, kind, order string
		advanced, unread  bool
		want              string
	}{
		{"host classic", "", "", false, false, "confirmed"},
		{"organization override", "HIERARCHY", "", false, false, "closed"},
		{"regional before classic", "NETWORK_REGIONAL", "BEFORE_CLASSIC_FIREWALL", false, false, "closed"},
		{"regional after classic", "NETWORK_REGIONAL", "AFTER_CLASSIC_FIREWALL", false, false, "confirmed"},
		{"secure tags", "HIERARCHY", "", true, false, "possible"},
		{"denied host IAM", "", "", false, true, "possible"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if strings.HasSuffix(r.URL.Path, "/networks/shared") {
					_ = json.NewEncoder(w).Encode(map[string]string{"networkFirewallPolicyEnforcementOrder": tc.order})
					return
				}
				calls++
				require.Equal(t, "/projects/host/regions/europe-west1/firewallPolicies/getEffectiveFirewalls", r.URL.Path)
				require.Equal(t, "https://www.googleapis.com/compute/v1/projects/host/global/networks/shared", r.URL.Query().Get("network"))
				if tc.unread {
					w.WriteHeader(403)
					return
				}
				match := map[string]any{"srcIpRanges": []string{"0.0.0.0/0"}, "layer4Configs": []any{map[string]any{"ipProtocol": "tcp", "ports": []string{"22"}}}}
				if tc.advanced {
					match["srcSecureTags"] = []any{map[string]string{"name": "tagValues/1"}}
				}
				rules := []any{map[string]any{"action": "deny", "direction": "INGRESS", "priority": 900, "match": match}}
				resp := map[string]any{"firewalls": []any{map[string]any{"name": "ssh", "network": "projects/host/global/networks/shared", "direction": "INGRESS", "priority": 100, "sourceRanges": []string{"0.0.0.0/0"}, "allowed": []any{map[string]any{"IPProtocol": "tcp", "ports": []string{"22"}}}}}}
				if tc.kind != "" {
					resp["firewallPolicys"] = []any{map[string]any{"name": "policy-1", "type": tc.kind, "rules": rules}}
				}
				_ = json.NewEncoder(w).Encode(resp)
			}))
			defer server.Close()
			svc, err := compute.NewService(t.Context(), option.WithEndpoint(server.URL+"/"), option.WithoutAuthentication())
			require.NoError(t, err)
			in := gceInstance{Name: "vm", Zone: "europe-west1-b", NetworkInterfaces: []gceNetworkInterface{{Network: "shared", NetworkProject: "host", PrivateIPv4: "10.0.0.2", PublicIPv4: "203.0.113.2"}}}
			var res collect.Result
			cache := map[effectiveNetworkKey]string{}
			for range 2 {
				observeEffectiveNetworks(t.Context(), svc, "service", &in, time.Now(), cache, &res)
			}
			require.Equal(t, 1, calls)
			require.Equal(t, tc.unread, res.Partial)
			vm := asset.Asset{ID: "vm", Type: "gce_instance", PublicIP: "203.0.113.2", AccountID: "service", Metadata: gceMetadata(in, nil, false)}
			vm.Metadata["firewall_rules_complete"] = "true"
			addInstanceNetworks(&res, map[string]bool{}, "service", vm.ID, in, time.Now())
			require.Len(t, res.Edges, 1)
			require.Equal(t, "host/network/shared", res.Edges[0].DstID)
			g := correlate.NewGraph(append(res.Assets, vm))
			rule := correlate.InternetReachability{}
			edges := rule.Correlate(g)
			if tc.want == "closed" {
				require.Empty(t, edges)
				require.Len(t, rule.Demotions(g), 1)
			} else {
				require.Len(t, edges, 1)
				require.Equal(t, tc.want, edges[0].Properties["public_access"])
			}
		})
	}
}

func TestEffectiveRulesRefusesAmbiguousHierarchyAndOversize(t *testing.T) {
	key := effectiveNetworkKey{owner: "owner", region: "us-west1", network: "default"}
	rule := &compute.FirewallPolicyRule{Priority: 10, Direction: "INGRESS", Action: "deny", Match: &compute.FirewallPolicyRuleMatcher{SrcIpRanges: []string{"0.0.0.0/0"}, Layer4Configs: []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "all"}}}}
	policy := &compute.RegionNetworkFirewallPoliciesGetEffectiveFirewallsResponseEffectiveFirewallPolicy{Name: "policy", Type: "HIERARCHY", Rules: []*compute.FirewallPolicyRule{rule}}
	response := &compute.RegionNetworkFirewallPoliciesGetEffectiveFirewallsResponse{FirewallPolicys: []*compute.RegionNetworkFirewallPoliciesGetEffectiveFirewallsResponseEffectiveFirewallPolicy{policy, policy}}
	_, rows, err := effectiveRules(response, key, "AFTER_CLASSIC_FIREWALL")
	require.NoError(t, err)
	require.Nil(t, rows)
	response.FirewallPolicys = response.FirewallPolicys[:1]
	rule.TargetServiceAccounts = []string{strings.Repeat("x", 65536)}
	_, rows, err = effectiveRules(response, key, "AFTER_CLASSIC_FIREWALL")
	require.NoError(t, err)
	require.Nil(t, rows)
}

func TestEffectiveRulesRefusesMissingClassicAction(t *testing.T) {
	key := effectiveNetworkKey{owner: "owner", region: "us-west1", network: "default"}
	response := &compute.RegionNetworkFirewallPoliciesGetEffectiveFirewallsResponse{Firewalls: []*compute.Firewall{{Name: "incomplete", Network: "projects/owner/global/networks/default", Direction: "INGRESS"}}}
	_, rows, err := effectiveRules(response, key, "AFTER_CLASSIC_FIREWALL")
	require.NoError(t, err)
	require.Nil(t, rows)
}
