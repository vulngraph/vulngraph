package iac

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPosture_AzureStorageAccount(t *testing.T) {
	const sa = "azurerm_storage_account.sa"
	acct := func(body string) string {
		return `resource "azurerm_storage_account" "sa" {
  name                     = "sa"
  account_tier             = "Standard"
  account_replication_type = "LRS"
` + body + `
}`
	}
	hardened := acct(`  allow_nested_items_to_be_public  = false
  shared_access_key_enabled        = false
  default_to_oauth_authentication  = true
  public_network_access_enabled    = false
  cross_tenant_replication_enabled = false
  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices", "Logging"]
  }
  blob_properties {
    versioning_enabled = true
    delete_retention_policy {
      days = 7
    }
    container_delete_retention_policy {
      days = 7
    }
  }`)
	runPostureCases(t, []postureCase{
		{"nested items public by default", acct(""), sa, "azure-storage-public-blob-access", OutcomeViolates},
		{"nested items private", hardened, sa, "azure-storage-public-blob-access", OutcomeClean},
		{"public access unknown", acct(`  allow_nested_items_to_be_public = var.public`), sa, "azure-storage-public-blob-access", OutcomeUnknown},
		{"https off", acct(`  https_traffic_only_enabled = false`), sa, "azure-storage-https-not-enforced", OutcomeViolates},
		{"https off, 3.x name", acct(`  enable_https_traffic_only = false`), sa, "azure-storage-https-not-enforced", OutcomeViolates},
		{"https by default", acct(""), sa, "azure-storage-https-not-enforced", OutcomeClean},
		{"tls 1.0", acct(`  min_tls_version = "TLS1_0"`), sa, "azure-storage-min-tls-below-12", OutcomeViolates},
		{"tls default 1.2", acct(""), sa, "azure-storage-min-tls-below-12", OutcomeClean},
		{"shared keys on by default", acct(""), sa, "azure-storage-shared-key-access", OutcomeViolates},
		{"shared keys off", hardened, sa, "azure-storage-shared-key-access", OutcomeClean},
		{"default network allow", acct(""), sa, "azure-storage-default-network-allow", OutcomeViolates},
		{"network disabled", hardened, sa, "azure-storage-default-network-allow", OutcomeClean},
		{"rules in a separate resource", acct("") + `
resource "azurerm_storage_account_network_rules" "r" {
  storage_account_id = azurerm_storage_account.sa.id
  default_action     = "Deny"
  bypass             = ["None"]
}`, sa, "azure-storage-trusted-services-bypass-off", OutcomeViolates},
		{"rules resource that may attach", acct("") + `
resource "azurerm_storage_account_network_rules" "r" {
  storage_account_id = var.account
  default_action     = "Deny"
}`, sa, "azure-storage-default-network-allow", OutcomeUnknown},
		{"bypass kept", hardened, sa, "azure-storage-trusted-services-bypass-off", OutcomeClean},
		{"portal not entra", acct(""), sa, "azure-storage-portal-not-entra-auth", OutcomeViolates},
		{"portal entra", hardened, sa, "azure-storage-portal-not-entra-auth", OutcomeClean},
		{"cross tenant replication explicit", acct(`  cross_tenant_replication_enabled = true`), sa, "azure-storage-cross-tenant-replication", OutcomeViolates},
		{"cross tenant default changed between majors", acct(""), sa, "azure-storage-cross-tenant-replication", OutcomeUnknown},
		{"cross tenant off", hardened, sa, "azure-storage-cross-tenant-replication", OutcomeClean},
		{"no blob soft delete", acct(""), sa, "azure-storage-blob-soft-delete-off", OutcomeViolates},
		{"blob soft delete", hardened, sa, "azure-storage-blob-soft-delete-off", OutcomeClean},
		{"container soft delete", hardened, sa, "azure-storage-container-soft-delete-off", OutcomeClean},
		{"no versioning", acct(""), sa, "azure-storage-blob-versioning-off", OutcomeViolates},
		{"versioning", hardened, sa, "azure-storage-blob-versioning-off", OutcomeClean},
		{"locally redundant", acct(""), sa, "azure-storage-not-geo-redundant", OutcomeViolates},
		{"geo redundant", `resource "azurerm_storage_account" "sa" {
  account_tier             = "Standard"
  account_replication_type = "GZRS"
}`, sa, "azure-storage-not-geo-redundant", OutcomeClean},
		{"replication unknown", `resource "azurerm_storage_account" "sa" {
  account_tier             = "Standard"
  account_replication_type = var.repl
}`, sa, "azure-storage-not-geo-redundant", OutcomeUnknown},
		{"key age is runtime state", acct(""), sa, "azure-storage-key-not-rotated", OutcomeUnknown},
	})
}

func TestPosture_AzureNSG(t *testing.T) {
	const nsg = "azurerm_network_security_group.nsg"
	rule := func(port, src string) string {
		return `resource "azurerm_network_security_group" "nsg" {
  name                = "nsg"
  resource_group_name = "rg"
  security_rule {
    name                       = "r"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "` + port + `"
    source_address_prefix      = "` + src + `"
    destination_address_prefix = "*"
  }
}`
	}
	runPostureCases(t, []postureCase{
		{"overflow cannot change rule ordering", strings.Replace(rule("22", "*"), "= 100", "= 4294967396", 1), nsg, "azure-nsg-ssh-not-open-internet", OutcomeUnknown},
		{"ssh from anywhere", rule("22", "*"), nsg, "azure-nsg-ssh-not-open-internet", OutcomeViolates},
		{"ssh from a private range", rule("22", "10.0.0.0/8"), nsg, "azure-nsg-ssh-not-open-internet", OutcomeClean},
		{"rdp from the internet tag", rule("3389", "Internet"), nsg, "azure-nsg-rdp-not-open-internet", OutcomeViolates},
		{"https from anywhere", rule("443", "0.0.0.0/0"), nsg, "azure-nsg-http-open-internet", OutcomeViolates},
		{"rule in a separate resource", `resource "azurerm_network_security_group" "nsg" {
  name                = "nsg"
  resource_group_name = "rg"
}
resource "azurerm_network_security_rule" "ssh" {
  name                        = "ssh"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
  resource_group_name         = "rg"
  network_security_group_name = azurerm_network_security_group.nsg.name
}`, nsg, "azure-nsg-ssh-not-open-internet", OutcomeViolates},
		{"higher priority deny closes it", `resource "azurerm_network_security_group" "nsg" {
  name = "nsg"
  security_rule {
    name                       = "deny"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
  security_rule {
    name                       = "ssh"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}`, nsg, "azure-nsg-ssh-not-open-internet", OutcomeClean},
		{"unknown source", rule("22", "${var.src}"), nsg, "azure-nsg-ssh-not-open-internet", OutcomeUnknown},
		{"a rule resource that may belong to it", `resource "azurerm_network_security_group" "nsg" {
  name = "nsg"
}
resource "azurerm_network_security_rule" "x" {
  network_security_group_name = var.nsg
}`, nsg, "azure-nsg-ssh-not-open-internet", OutcomeUnknown},
		{"no rules at all is not read as closed", `resource "azurerm_network_security_group" "nsg" { name = "nsg" }`, nsg, "azure-nsg-all-ports-open-internet", OutcomeUnknown},
		{"flow logs live elsewhere", rule("22", "*"), nsg, "azure-nsg-flow-logs-not-analysed", OutcomeUnknown},
	})
}

// The serialised rules match the collector's nsgRule encoding byte for byte.
func TestAzureNSG_IngressEncoding(t *testing.T) {
	rs, errs := parseFiles(map[string]string{"main.tf": `resource "azurerm_network_security_group" "nsg" {
  security_rule {
    name                       = "web"
    priority                   = 120
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["80", "8000-8100"]
    source_address_prefixes    = ["1.2.3.0/24"]
    destination_address_prefix = "VirtualNetwork"
  }
  security_rule {
    name                       = "out"
    priority                   = 130
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}`})
	require.Nil(t, errs)
	ds := Translate(rs)
	require.Len(t, ds, 1)
	require.Equal(t, `[{"protocol":"tcp","from_port":80,"to_port":80,"cidrs":["1.2.3.0/24"],"source_ports":["*"],"destinations":["VirtualNetwork"],"access":"allow","priority":120},`+
		`{"protocol":"tcp","from_port":8000,"to_port":8100,"cidrs":["1.2.3.0/24"],"source_ports":["*"],"destinations":["VirtualNetwork"],"access":"allow","priority":120}]`,
		ds[0].Asset.Metadata["ingress"])
	require.Equal(t, "true", ds[0].Asset.Metadata["nsg_rules_complete"])
}

func TestPosture_AzureKeyVault(t *testing.T) {
	const kv = "azurerm_key_vault.kv"
	vault := func(body string) string {
		return `resource "azurerm_key_vault" "kv" {
  name     = "kv"
  sku_name = "standard"
` + body + `
}`
	}
	hardened := vault(`  purge_protection_enabled      = true
  enable_rbac_authorization     = true
  public_network_access_enabled = false`) + `
resource "azurerm_monitor_diagnostic_setting" "kv" {
  target_resource_id         = azurerm_key_vault.kv.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.w.id
  enabled_log {
    category_group = "audit"
  }
}`
	runPostureCases(t, []postureCase{
		{"no purge protection by default", vault(""), kv, "azure-keyvault-no-purge-protection", OutcomeViolates},
		{"purge protection", hardened, kv, "azure-keyvault-no-purge-protection", OutcomeClean},
		{"purge protection unknown", vault(`  purge_protection_enabled = var.p`), kv, "azure-keyvault-no-purge-protection", OutcomeUnknown},
		{"public by default", vault(""), kv, "azure-keyvault-public-network-access", OutcomeViolates},
		{"public off", hardened, kv, "azure-keyvault-public-network-access", OutcomeClean},
		{"access policy model by default", vault(""), kv, "azure-keyvault-access-policy-model", OutcomeViolates},
		{"rbac, 4.x name", vault(`  rbac_authorization_enabled = true`), kv, "azure-keyvault-access-policy-model", OutcomeClean},
		{"audit logged by an attached setting", hardened, kv, "azure-keyvault-audit-logging-off", OutcomeClean},
		{"no setting here is not proof of none", vault(""), kv, "azure-keyvault-audit-logging-off", OutcomeUnknown},
		{"key expiry is data-plane state", hardened, kv, "azure-keyvault-rbac-key-no-expiry", OutcomeUnknown},
	})
}

func TestPosture_AzureSQLServer(t *testing.T) {
	const s = "azurerm_mssql_server.sql"
	runPostureCases(t, []postureCase{
		{"public by default", `resource "azurerm_mssql_server" "sql" { version = "12.0" }`, s, "azure-sql-server-public-network-access", OutcomeViolates},
		{"public off", `resource "azurerm_mssql_server" "sql" { public_network_access_enabled = false }`, s, "azure-sql-server-public-network-access", OutcomeClean},
		{"unknown", `resource "azurerm_mssql_server" "sql" { public_network_access_enabled = var.p }`, s, "azure-sql-server-public-network-access", OutcomeUnknown},
	})
}

func TestPosture_AzureAKS(t *testing.T) {
	const c = "azurerm_kubernetes_cluster.aks"
	aks := func(body string) string {
		return `resource "azurerm_kubernetes_cluster" "aks" {
  name = "aks"
  default_node_pool {
    name = "system"
  }
` + body + `
}`
	}
	hardened := aks(`  private_cluster_enabled   = true
  local_account_disabled    = true
  workload_identity_enabled = true
  azure_policy_enabled      = true
  automatic_upgrade_channel = "stable"
  node_os_upgrade_channel   = "NodeImage"
  azure_active_directory_role_based_access_control {
    azure_rbac_enabled = true
  }
  network_profile {
    network_plugin = "azure"
    network_policy = "calico"
  }
  microsoft_defender {
    log_analytics_workspace_id = "w"
  }
  key_management_service {
    key_vault_key_id = "k"
  }`)
	runPostureCases(t, []postureCase{
		{"public api, no ranges", aks(""), c, "azure-aks-api-unrestricted", OutcomeViolates},
		{"ranges", aks(`  api_server_access_profile {
    authorized_ip_ranges = ["10.0.0.0/8"]
  }`), c, "azure-aks-api-unrestricted", OutcomeClean},
		{"public but ranged", aks(`  api_server_authorized_ip_ranges = ["10.0.0.0/8"]`), c, "azure-aks-api-public", OutcomeViolates},
		{"private", hardened, c, "azure-aks-api-public", OutcomeClean},
		{"ranges unknown", aks(`  api_server_access_profile {
    authorized_ip_ranges = var.ranges
  }`), c, "azure-aks-api-unrestricted", OutcomeUnknown},
		{"no network policy", aks(""), c, "azure-aks-no-network-policy", OutcomeViolates},
		{"calico", hardened, c, "azure-aks-no-network-policy", OutcomeClean},
		{"cilium dataplane", aks(`  network_profile {
    network_plugin     = "azure"
    network_data_plane = "cilium"
  }`), c, "azure-aks-no-network-policy", OutcomeClean},
		{"rbac off", aks(`  role_based_access_control_enabled = false`), c, "azure-aks-rbac-disabled", OutcomeViolates},
		{"rbac default", aks(""), c, "azure-aks-rbac-disabled", OutcomeClean},
		{"no entra", aks(""), c, "azure-aks-no-entra-integration", OutcomeViolates},
		{"entra", hardened, c, "azure-aks-no-entra-integration", OutcomeClean},
		{"local accounts with entra", aks(`  azure_active_directory_role_based_access_control {}`), c, "azure-aks-local-accounts-enabled", OutcomeViolates},
		{"local accounts off", hardened, c, "azure-aks-local-accounts-enabled", OutcomeClean},
		{"no azure rbac", aks(`  azure_active_directory_role_based_access_control {}`), c, "azure-aks-no-azure-rbac", OutcomeViolates},
		{"defender off", aks(""), c, "azure-aks-defender-disabled", OutcomeViolates},
		{"defender", hardened, c, "azure-aks-defender-disabled", OutcomeClean},
		{"no policy addon", aks(""), c, "azure-aks-no-azure-policy-addon", OutcomeViolates},
		{"policy addon", hardened, c, "azure-aks-no-azure-policy-addon", OutcomeClean},
		{"no workload identity", aks(""), c, "azure-aks-workload-identity-disabled", OutcomeViolates},
		{"workload identity", hardened, c, "azure-aks-workload-identity-disabled", OutcomeClean},
		{"no kms", aks(""), c, "azure-aks-secrets-no-kms", OutcomeViolates},
		{"kms", hardened, c, "azure-aks-secrets-no-kms", OutcomeClean},
		{"no auto upgrade", aks(""), c, "azure-aks-no-auto-upgrade", OutcomeViolates},
		{"auto upgrade", hardened, c, "azure-aks-no-auto-upgrade", OutcomeClean},
		{"node os channel default changed", aks(""), c, "azure-aks-node-os-upgrade-off", OutcomeUnknown},
		{"node os unmanaged", aks(`  node_os_upgrade_channel = "Unmanaged"`), c, "azure-aks-node-os-upgrade-off", OutcomeViolates},
		{"node os image", hardened, c, "azure-aks-node-os-upgrade-off", OutcomeClean},
		{"node public ip on an attached pool", aks("") + `
resource "azurerm_kubernetes_cluster_node_pool" "user" {
  name                   = "user"
  kubernetes_cluster_id  = azurerm_kubernetes_cluster.aks.id
  node_public_ip_enabled = true
}`, c, "azure-aks-node-public-ip", OutcomeViolates},
		{"no node public ips", aks(""), c, "azure-aks-node-public-ip", OutcomeClean},
		{"a pool that may attach", aks("") + `
resource "azurerm_kubernetes_cluster_node_pool" "user" {
  kubernetes_cluster_id = var.cluster
}`, c, "azure-aks-node-public-ip", OutcomeUnknown},
	})
}

func TestPosture_AzureEvaluatedSet(t *testing.T) {
	nsg := `resource "azurerm_network_security_group" "nsg" {
  security_rule {
    name                       = "winrm"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "5985"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}`
	const n = "azurerm_network_security_group.nsg"
	requirePosture(t, nsg, n, "azure-nsg-winrm-not-open-internet", OutcomeViolates)
	requirePosture(t, nsg, n, "azure-nsg-udp-open-internet", OutcomeClean)
	requirePosture(t, nsg, n, "azure-nsg-all-ports-open-internet", OutcomeClean)

	const sa = "azurerm_storage_account.sa"
	keysOff := `resource "azurerm_storage_account" "sa" {
  shared_access_key_enabled = false
  network_rules {
    default_action = "Deny"
  }
}`
	requireEvaluated(t, keysOff, sa, "azure-storage-key-not-rotated", "azure-storage-no-key-expiry-policy", "azure-storage-public-network-access")
	requirePosture(t, keysOff, sa, "azure-storage-public-network-access", OutcomeViolates)

	const kv = "azurerm_key_vault.kv"
	requireEvaluated(t, `resource "azurerm_key_vault" "kv" { enable_rbac_authorization = true }`, kv,
		"azure-keyvault-policy-key-no-expiry", "azure-keyvault-policy-secret-no-expiry")
	requirePosture(t, `resource "azurerm_key_vault" "kv" {}`, kv, "azure-keyvault-policy-key-no-expiry", OutcomeUnknown)
}

// A FileStorage account has no blob service: the blob checks never apply to
// it live, so a declaration must not raise them either.
func TestPosture_AzureFileStorageHasNoBlobService(t *testing.T) {
	tf := `resource "azurerm_storage_account" "sa" {
  name                     = "sa"
  account_kind             = "FileStorage"
  account_tier             = "Premium"
  account_replication_type = "LRS"
}`
	got := postureOutcomes(t, map[string]string{"main.tf": tf})["azurerm_storage_account.sa"]
	for _, id := range []string{"azure-storage-blob-soft-delete-off", "azure-storage-container-soft-delete-off", "azure-storage-blob-versioning-off"} {
		require.NotEqual(t, OutcomeViolates, got[id], id)
	}
	requirePosture(t, strings.Replace(tf, "FileStorage", "StorageV2", 1), "azurerm_storage_account.sa", "azure-storage-blob-soft-delete-off", OutcomeViolates)
}

func TestPosture_AzureWebApp(t *testing.T) {
	const app = "azurerm_linux_web_app.app"
	web := func(body string) string {
		return `resource "azurerm_linux_web_app" "app" {
  name                = "app"
  resource_group_name = "rg"
  location            = "westeurope"
  service_plan_id     = "plan"
  site_config {
` + body + `
  }
}`
	}
	runPostureCases(t, []postureCase{
		{"https not forced", web(``), app, "azure-webapp-no-https-only", OutcomeViolates},
		{"https forced", `resource "azurerm_linux_web_app" "app" {
  name                = "app"
  resource_group_name = "rg"
  location            = "westeurope"
  service_plan_id     = "plan"
  https_only          = true
  site_config {}
}`, app, "azure-webapp-no-https-only", OutcomeClean},
		{"old tls", web(`minimum_tls_version = "1.0"`), app, "azure-webapp-no-tls12", OutcomeViolates},
		{"default tls", web(``), app, "azure-webapp-no-tls12", OutcomeClean},
		{"function app without https only", `resource "azurerm_linux_function_app" "fn" {
  name                = "fn"
  resource_group_name = "rg"
  location            = "westeurope"
  service_plan_id     = "plan"
  site_config {}
}`, "azurerm_linux_function_app.fn", "azure-webapp-no-https-only", OutcomeViolates},
	})
}
