package iac

import "github.com/vulngraph/vulngraph/internal/app/asset"

// azureWebAppTranslators: App Service web apps (internal/collect/azure/webapps.go).
// The legacy azurerm_app_service spells two attributes differently from the
// linux/windows web app resources, and both are read.
var azureWebAppTranslators = map[string]translator{
	"azurerm_linux_web_app":   {provider: asset.ProviderAzure, assetType: "azure_webapp", build: azWebApp},
	"azurerm_windows_web_app": {provider: asset.ProviderAzure, assetType: "azure_webapp", build: azWebApp},
	"azurerm_app_service":     {provider: asset.ProviderAzure, assetType: "azure_webapp", build: azWebApp},
	// Function apps are App Service sites in ARM, so the collector lists them as web apps.
	"azurerm_function_app":         {provider: asset.ProviderAzure, assetType: "azure_webapp", build: azWebApp},
	"azurerm_linux_function_app":   {provider: asset.ProviderAzure, assetType: "azure_webapp", build: azWebApp},
	"azurerm_windows_function_app": {provider: asset.ProviderAzure, assetType: "azure_webapp", build: azWebApp},
}

// azWebApp mirrors the web app collector: azurewebsites.net is always
// reachable, https_only and client certificates default off, and the minimum
// TLS version defaults to 1.2 in the provider. A site_config the configuration
// does not settle leaves min_tls_version unwritten, which is unknown, not clean.
func azWebApp(r Resource, _ *Index) (translation, bool) {
	m := meta{"public": "true"}
	tr := translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}
	https, ok := r.Bool("https_only", false)
	m.boolean("https_only", https, ok)

	certOn, ok := azBool(r.Body, []string{"client_certificate_enabled", "client_cert_enabled"}, false)
	m.boolean("client_cert_enabled", certOn, ok)
	if ok && !certOn {
		m["client_cert_required"] = "false"
	} else if mode, mok := r.Str("client_certificate_mode", "", false); ok && mok {
		m.boolean("client_cert_required", mode == "Required", true)
	}

	if sc, present, ok := gcpBlock(r.Body, "site_config"); ok {
		tls, tok := "1.2", true
		if present {
			tls, tok = azStr(sc.Body, []string{"minimum_tls_version", "min_tls_version"}, "1.2", true)
		}
		m.str("min_tls_version", tls, tok)
	}
	return tr, true
}
