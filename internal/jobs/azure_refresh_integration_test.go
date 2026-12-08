//go:build integration

package jobs

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// Two Azure VMs have independent NIC and subnet NSGs. Both layers must
// admit the same packet. The control remains reachable during each change.
type azureAttachmentFixture struct {
	base   *changeObservation
	closed atomic.Int32 // 1 closes the target subnet; 2 closes the NIC
}

const refreshAzureNSGPrefix = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/"

func (f *azureAttachmentFixture) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	res, err := f.base.Collect(ctx, cfg)
	if err != nil {
		return res, err
	}
	now := time.Now()
	for _, name := range []string{"target", "control"} {
		vm := asset.Asset{ID: "az-vm-" + name, Name: name, Type: "azure_vm", PublicIP: "203.0.113.4", Provider: asset.ProviderAzure, AccountID: "sub", LastSeen: now, DiscoveredAt: now, Metadata: map[string]string{"network_interfaces_complete": "true", "direct_public_ip": "true", "nic_nsgs": fmt.Sprintf(`[{"public":true,"endpoint_known":true,"public_ip":"203.0.113.4","private_ip":"10.0.0.4","nsg_ids":["%s-subnet","%s-nic"]}]`, refreshAzureNSGPrefix+name, refreshAzureNSGPrefix+name)}}
		res.Assets = append(res.Assets, vm)
		for i, layer := range []string{"subnet", "nic"} {
			ingress := `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["*"],"destinations":["*"],"source_ports":["*"],"access":"allow","priority":200}]`
			if name == "target" && f.closed.Load() == int32(i+1) {
				ingress = "[]"
			}
			res.Assets = append(res.Assets, asset.Asset{ID: refreshAzureNSGPrefix + name + "-" + layer, Name: layer, Type: "security_group", Provider: asset.ProviderAzure, AccountID: "sub", LastSeen: now, DiscoveredAt: now, Metadata: map[string]string{"ingress": ingress, "nsg_rules_complete": "true"}})
		}
	}
	return res, nil
}
