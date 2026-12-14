package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// Azure Container Registry access settings (internal/collect/azure/acr.go and
// the azurerm_container_registry translator). A setting the API or the
// configuration did not report is absent, and an absent key is unknown.

var azureACRAdminUser = Check{
	ID: "azure-acr-admin-user-enabled", Title: "Container registry has its admin user enabled",
	Description: "The registry's built-in admin account is a single shared username and password with push and pull rights, not tied to a person or an Azure role, so its use cannot be attributed and it cannot be scoped to one repository.",
	Remediation: "Disable it with `az acr update --name REGISTRY --admin-enabled false` and give each workload an identity with the `AcrPull` (or `AcrPush`) role instead. Rotate the admin passwords if they were ever used.",
	Type:        "misconfiguration", Severity: finding.SeverityMedium, Provider: asset.ProviderAzure, AssetType: "azure_container_registry",
	Violates: func(a asset.Asset) bool { return a.Metadata["admin_user_enabled"] == "true" },
}

var azureACRAnonymousPull = Check{
	ID: "azure-acr-anonymous-pull-enabled", Title: "Container registry allows anonymous image pulls",
	Description: "Anyone who can reach the registry can pull every image in it without credentials, including layers that may hold source code, configuration and baked-in secrets.",
	Remediation: "Disable it with `az acr update --name REGISTRY --anonymous-pull-enabled false`, and move any image that must be public to a separate registry.",
	Type:        "exposure", Severity: finding.SeverityHigh, Provider: asset.ProviderAzure, AssetType: "azure_container_registry",
	Violates: func(a asset.Asset) bool { return a.Metadata["anonymous_pull_enabled"] == "true" },
}
