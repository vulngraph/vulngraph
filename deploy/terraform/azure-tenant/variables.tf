variable "tenant_id" { type = string }
variable "management_group_id" {
  type    = string
  default = ""
}
variable "auth_mode" {
  type    = string
  default = "client_secret"
  validation {
    condition     = contains(["client_secret", "federated_oidc", "none"], var.auth_mode)
    error_message = "Unsupported auth_mode."
  }
}
variable "use_existing_service_principal" {
  type    = bool
  default = false
}
variable "existing_service_principal_object_id" {
  type    = string
  default = ""
}
variable "multi_tenant" {
  type    = bool
  default = false
}
variable "application_display_name" {
  type    = string
  default = "Vulngraph"
}
variable "client_secret_end_date" {
  type    = string
  default = null
}
variable "oidc_issuer" {
  type    = string
  default = ""
}
variable "oidc_subject" {
  type    = string
  default = ""
}
variable "oidc_token_file" {
  type    = string
  default = "/var/run/secrets/tokens/vulngraph"
}
variable "enable_entra_graph_permissions" {
  type    = bool
  default = false
}
variable "enable_key_vault_reader" {
  type    = bool
  default = false
}
variable "enable_acr_pull" {
  type    = bool
  default = false
}

variable "existing_client_secret" {
  description = "Client secret for an existing service principal when auth_mode is client_secret."
  type        = string
  sensitive   = true
  default     = ""
}
