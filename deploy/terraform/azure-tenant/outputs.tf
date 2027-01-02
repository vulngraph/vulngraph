output "tenant_id" { value = var.tenant_id }
output "client_id" { value = local.client_id }
output "service_principal_object_id" { value = local.principal_id }
output "client_secret" {
  value     = var.use_existing_service_principal ? (var.existing_client_secret != "" ? var.existing_client_secret : null) : try(azuread_application_password.this[0].value, null)
  sensitive = true
}
output "management_group_scope" { value = local.scope }
output "vulngraph_connector_config" {
  value = merge(
    { tenant_id = var.tenant_id, client_id = local.client_id, management_group_id = var.management_group_id != "" ? var.management_group_id : var.tenant_id },
    var.auth_mode == "client_secret" ? { auth_mode = "client_secret", client_secret = var.use_existing_service_principal ? var.existing_client_secret : try(azuread_application_password.this[0].value, "") } : {},
    var.auth_mode == "federated_oidc" ? { auth_mode = "workload_identity_oidc", oidc_token_file = var.oidc_token_file } : {},
    var.auth_mode == "none" ? { auth_mode = "ambient" } : {}
  )
  sensitive = true
}
