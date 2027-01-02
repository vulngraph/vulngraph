locals {
  wif_provider_name = var.auth_mode == "aws_wif" ? google_iam_workload_identity_pool_provider.aws[0].name : var.auth_mode == "k8s_oidc" ? google_iam_workload_identity_pool_provider.oidc[0].name : ""
  audience          = local.wif_provider_name == "" ? "" : "//iam.googleapis.com/${local.wif_provider_name}"
  impersonation_url = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${google_service_account.collector.email}:generateAccessToken"
}
output "service_account_email" { value = google_service_account.collector.email }
output "workload_identity_audience" { value = local.audience }
output "service_account_impersonation_url" { value = local.impersonation_url }
output "parent" { value = var.parent }
output "vulngraph_connector_config" {
  value = merge({ parent = var.parent },
    var.auth_mode == "aws_wif" ? { auth_mode = "workload_identity_aws", workload_identity_audience = local.audience, service_account_impersonation_url = local.impersonation_url, aws_region = var.aws_region } : {},
    var.auth_mode == "k8s_oidc" ? { auth_mode = "workload_identity_oidc", workload_identity_audience = local.audience, service_account_impersonation_url = local.impersonation_url, oidc_token_file = "/var/run/secrets/tokens/vulngraph" } : {},
    var.auth_mode == "gke_wif" ? { auth_mode = "ambient" } : {},
    var.auth_mode == "sa_only" ? { auth_mode = "ambient" } : {}
  )
}
