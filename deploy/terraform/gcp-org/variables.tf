variable "parent" {
  type = string
  validation {
    condition     = can(regex("^(organizations|folders)/[0-9]+$", var.parent))
    error_message = "parent must be organizations/<id> or folders/<id>."
  }
}
variable "project_id" { type = string }
variable "auth_mode" {
  type    = string
  default = "gke_wif"
  validation {
    condition     = contains(["gke_wif", "aws_wif", "k8s_oidc", "sa_only"], var.auth_mode)
    error_message = "Unsupported auth_mode."
  }
}
variable "service_account_id" {
  type    = string
  default = "vulngraph-collector"
}
variable "aws_account_id" {
  type    = string
  default = ""
}
variable "aws_role_name" {
  type    = string
  default = ""
}
variable "aws_region" {
  type    = string
  default = ""
}
variable "k8s_oidc_issuer_uri" {
  type    = string
  default = ""
}
variable "k8s_service_account_subject" {
  type    = string
  default = ""
}
variable "gke_service_account_member" {
  type    = string
  default = ""
}
variable "use_custom_role" {
  type    = bool
  default = true
}
variable "enable_org_posture_role" {
  type    = bool
  default = true
}
variable "enable_artifact_registry_reader" {
  type    = bool
  default = false
}
variable "organization_id" {
  description = "Organization that owns custom roles when parent is a folder; required for custom or posture roles."
  type        = string
  default     = ""
}
