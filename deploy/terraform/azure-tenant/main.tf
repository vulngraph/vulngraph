terraform {
  required_version = ">= 1.5"
  required_providers {
    azuread = { source = "hashicorp/azuread", version = ">= 2.47" }
    azurerm = { source = "hashicorp/azurerm", version = ">= 3.0" }
  }
}

data "azuread_client_config" "current" {}
data "azurerm_client_config" "current" {}
data "azuread_service_principal" "existing" {
  count     = var.use_existing_service_principal ? 1 : 0
  object_id = var.existing_service_principal_object_id
}
data "azuread_service_principal" "graph" {
  count     = var.enable_entra_graph_permissions ? 1 : 0
  client_id = "00000003-0000-0000-c000-000000000000"
}
locals {
  scope        = "/providers/Microsoft.Management/managementGroups/${var.management_group_id != "" ? var.management_group_id : var.tenant_id}"
  principal_id = var.use_existing_service_principal ? data.azuread_service_principal.existing[0].object_id : azuread_service_principal.this[0].object_id
  client_id    = var.use_existing_service_principal ? data.azuread_service_principal.existing[0].client_id : azuread_application.this[0].client_id
  graph_roles  = toset(["Policy.Read.All", "Policy.Read.DeviceConfiguration", "AuditLog.Read.All", "User.Read.All", "RoleManagement.Read.Directory", "Organization.Read.All"])
  roles        = toset(concat(["Reader"], var.enable_key_vault_reader ? ["Key Vault Reader"] : [], var.enable_acr_pull ? ["AcrPull"] : []))
}
resource "azuread_application" "this" {
  count            = var.use_existing_service_principal ? 0 : 1
  display_name     = var.application_display_name
  sign_in_audience = var.multi_tenant ? "AzureADMultipleOrgs" : "AzureADMyOrg"
  lifecycle {
    precondition {
      condition     = lower(var.tenant_id) == lower(data.azuread_client_config.current.tenant_id) && lower(var.tenant_id) == lower(data.azurerm_client_config.current.tenant_id)
      error_message = "Both providers must target tenant_id."
    }
  }
}
resource "azuread_service_principal" "this" {
  count     = var.use_existing_service_principal ? 0 : 1
  client_id = azuread_application.this[0].client_id
}
resource "azuread_application_password" "this" {
  count          = !var.use_existing_service_principal && var.auth_mode == "client_secret" ? 1 : 0
  application_id = azuread_application.this[0].id
  end_date       = var.client_secret_end_date
}
resource "azuread_application_federated_identity_credential" "this" {
  count          = !var.use_existing_service_principal && var.auth_mode == "federated_oidc" ? 1 : 0
  application_id = azuread_application.this[0].id
  display_name   = "vulngraph"
  audiences      = ["api://AzureADTokenExchange"]
  issuer         = var.oidc_issuer
  subject        = var.oidc_subject
  lifecycle {
    precondition {
      condition     = var.oidc_issuer != "" && var.oidc_subject != ""
      error_message = "oidc_issuer and oidc_subject are required for federated_oidc."
    }
  }
}
resource "azurerm_role_assignment" "this" {
  for_each             = local.roles
  scope                = local.scope
  role_definition_name = each.value
  principal_id         = local.principal_id
  lifecycle {
    precondition {
      condition     = lower(var.tenant_id) == lower(data.azuread_client_config.current.tenant_id) && lower(var.tenant_id) == lower(data.azurerm_client_config.current.tenant_id)
      error_message = "Both providers must target tenant_id."
    }
    precondition {
      condition     = !var.use_existing_service_principal || var.existing_service_principal_object_id != ""
      error_message = "Existing service principals require an object id."
    }
    precondition {
      condition     = !var.use_existing_service_principal || var.auth_mode != "client_secret" || var.existing_client_secret != ""
      error_message = "existing_client_secret is required for an existing service principal in client_secret mode."
    }
    precondition {
      condition     = var.auth_mode != "federated_oidc" || (var.oidc_issuer != "" && var.oidc_subject != "")
      error_message = "oidc_issuer and oidc_subject are required; existing applications must have the matching federated credential configured separately."
    }
  }
}
resource "azuread_app_role_assignment" "graph" {
  for_each            = var.enable_entra_graph_permissions ? local.graph_roles : toset([])
  app_role_id         = data.azuread_service_principal.graph[0].app_role_ids[each.value]
  principal_object_id = local.principal_id
  resource_object_id  = data.azuread_service_principal.graph[0].object_id
}
