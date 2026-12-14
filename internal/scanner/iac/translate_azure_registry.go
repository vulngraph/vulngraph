package iac

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// azureRegistryTranslators: container registries (internal/collect/azure/acr.go)
// and managed disks (disks.go).
var azureRegistryTranslators = map[string]translator{
	"azurerm_container_registry": {provider: asset.ProviderAzure, assetType: "azure_container_registry", build: azContainerRegistry},
	"azurerm_managed_disk":       {provider: asset.ProviderAzure, assetType: "azure_disk", build: azManagedDisk},
}

// azContainerRegistry mirrors acrMetadata. The admin user and anonymous pull
// default to off and public network access to on, as the provider does. The
// login server and the image listing are runtime state the configuration does
// not settle, so they stay absent.
func azContainerRegistry(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}
	sku, ok := r.Str("sku", "", false)
	m.str("sku", sku, ok)
	admin, ok := r.Bool("admin_enabled", false)
	m.boolean("admin_user_enabled", admin, ok)
	anon, ok := r.Bool("anonymous_pull_enabled", false)
	m.boolean("anonymous_pull_enabled", anon, ok)
	pna, ok := r.Bool("public_network_access_enabled", true)
	if ok {
		m["public_network_access"] = strings.ToLower(azEnabled(pna))
	}
	return tr, true
}

// azManagedDisk mirrors diskMetadata for the settings the configuration
// states: encryption type (a disk encryption set means a customer-managed
// key), network access policy and public network access, and so whether the
// disk can be exported over the internet. Whether the disk is attached to a VM
// is settled by other resources and by runtime, so vm_attached stays absent.
func azManagedDisk(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}

	policy, pok := r.Str("network_access_policy", "AllowAll", true)
	m.str("network_access_policy", policy, pok)
	pna, nok := azBool(r.Body, []string{"public_network_access_enabled"}, true)
	if nok {
		m["public_network_access"] = azEnabled(pna)
	}
	if pok && nok {
		exportable := pna && strings.EqualFold(policy, "AllowAll")
		m.boolean("internet_exportable", exportable, true)
		if exportable {
			m["public_access"] = asset.PublicAccessPossible
		}
	}
	m.str("encryption_type", azDiskEncryption(r), true)
	return tr, true
}

// azDiskEncryption is the encryption type the platform reports for the disk.
func azDiskEncryption(r Resource) string {
	if _, p := r.Get("disk_encryption_set_id"); p != Unset {
		return "EncryptionAtRestWithCustomerKey"
	}
	return "EncryptionAtRestWithPlatformKey"
}
