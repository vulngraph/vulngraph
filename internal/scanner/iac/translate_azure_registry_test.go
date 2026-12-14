package iac

import "testing"

func TestPosture_AzureContainerRegistry(t *testing.T) {
	const reg = "azurerm_container_registry.acr"
	acr := func(body string) string {
		return `resource "azurerm_container_registry" "acr" {
  name                = "acr"
  resource_group_name = "rg"
  location            = "westeurope"
  sku                 = "Premium"
` + body + `
}`
	}
	runPostureCases(t, []postureCase{
		{"admin user off by default", acr(""), reg, "azure-acr-admin-user-enabled", OutcomeClean},
		{"admin user on", acr("  admin_enabled = true"), reg, "azure-acr-admin-user-enabled", OutcomeViolates},
		{"admin user off", acr("  admin_enabled = false"), reg, "azure-acr-admin-user-enabled", OutcomeClean},
		{"admin user from a variable is unknown", acr("  admin_enabled = var.admin"), reg, "azure-acr-admin-user-enabled", OutcomeUnknown},
		{"anonymous pull off by default", acr(""), reg, "azure-acr-anonymous-pull-enabled", OutcomeClean},
		{"anonymous pull on", acr("  anonymous_pull_enabled = true"), reg, "azure-acr-anonymous-pull-enabled", OutcomeViolates},
		{"anonymous pull from a variable is unknown", acr("  anonymous_pull_enabled = var.anon"), reg, "azure-acr-anonymous-pull-enabled", OutcomeUnknown},
	})
}

func TestPosture_AzureManagedDisk(t *testing.T) {
	const disk = "azurerm_managed_disk.d"
	d := func(body string) string {
		return `resource "azurerm_managed_disk" "d" {
  name                 = "d"
  location             = "westeurope"
  resource_group_name  = "rg"
  storage_account_type = "Premium_LRS"
  create_option        = "Empty"
  disk_size_gb         = 10
` + body + `
}`
	}
	runPostureCases(t, []postureCase{
		{"exportable by default", d(""), disk, "azure-disk-internet-exportable", OutcomeViolates},
		{"deny all", d(`  network_access_policy = "DenyAll"`), disk, "azure-disk-internet-exportable", OutcomeClean},
		{"allow private", d(`  network_access_policy = "AllowPrivate"`), disk, "azure-disk-internet-exportable", OutcomeClean},
		{"public access off", d("  public_network_access_enabled = false"), disk, "azure-disk-internet-exportable", OutcomeClean},
		{"policy from a variable is unknown", d("  network_access_policy = var.policy"), disk, "azure-disk-internet-exportable", OutcomeUnknown},
	})
}
