terraform {
  required_version = ">= 1.5"
  required_providers {
    google = { source = "hashicorp/google", version = ">= 5.0" }
  }
}

data "google_project" "host" { project_id = var.project_id }

locals {
  is_org    = startswith(var.parent, "organizations/")
  parent_id = split("/", var.parent)[1]
  org_id    = local.is_org ? local.parent_id : var.organization_id
  collector_permissions = [
    "compute.projects.get", "compute.instances.list", "compute.firewalls.list", "compute.networks.getRegionEffectiveFirewalls", "compute.networks.get",
    "compute.networks.list", "compute.subnetworks.list", "compute.regions.list", "compute.images.list", "compute.snapshots.list",
    "compute.forwardingRules.list", "compute.globalForwardingRules.list", "compute.backendServices.list", "compute.regionBackendServices.list",
    "compute.instanceGroups.list", "compute.sslCertificates.list", "compute.regionSslCertificates.list", "compute.sslPolicies.list",
    "compute.regionSslPolicies.list", "compute.targetHttpsProxies.list", "compute.regionTargetHttpsProxies.list", "compute.targetSslProxies.list",
    "dns.managedZones.list", "dns.resourceRecordSets.list", "dns.policies.list", "storage.buckets.list", "storage.buckets.get",
    "bigquery.datasets.get", "bigquery.tables.list", "bigquery.tables.get", "appengine.services.list", "appengine.versions.list",
    "cloudkms.locations.list", "cloudkms.keyRings.list", "cloudkms.cryptoKeys.list", "apikeys.keys.list", "artifactregistry.locations.list",
    "artifactregistry.repositories.list", "binaryauthorization.policy.get", "serviceusage.services.get", "accessapproval.settings.get",
    "essentialcontacts.contacts.list", "resourcemanager.projects.get", "orgpolicy.policies.get", "logging.sinks.list", "logging.logMetrics.list",
    "monitoring.alertPolicies.list", "container.clusters.list", "cloudfunctions.functions.list", "run.services.list", "run.revisions.get",
    "cloudbuild.buildtriggers.list",
    "cloudsql.instances.list", "dataproc.clusters.list", "secretmanager.secrets.list", "iam.serviceAccounts.list", "iam.serviceAccountKeys.list",
    "iam.roles.get", "policyanalyzer.serviceAccountLastAuthenticationActivities.query", "policyanalyzer.serviceAccountKeyLastAuthenticationActivities.query",
    "osconfig.inventories.list", "resourcemanager.folders.list", "resourcemanager.projects.list", "resourcemanager.organizations.get"
  ]
  posture_permissions = ["resourcemanager.organizations.get", "logging.sinks.list", "essentialcontacts.contacts.list", "accessapproval.settings.get", "accesscontextmanager.policies.list", "accesscontextmanager.servicePerimeters.list", "orgpolicy.policies.get"]
  roles = merge(
    { collector = var.use_custom_role ? google_organization_iam_custom_role.collector[0].name : "roles/viewer", security_reviewer = "roles/iam.securityReviewer" },
    var.enable_org_posture_role ? { posture = google_organization_iam_custom_role.posture[0].name } : {},
    var.enable_artifact_registry_reader ? { artifact_registry = "roles/artifactregistry.reader" } : {}
  )
  uses_pool = contains(["aws_wif", "k8s_oidc"], var.auth_mode)
  identity_member = var.auth_mode == "gke_wif" ? var.gke_service_account_member : (
    var.auth_mode == "aws_wif" ? "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.this[0].name}/attribute.aws_role/${var.aws_role_name}" :
    var.auth_mode == "k8s_oidc" ? "principal://iam.googleapis.com/${google_iam_workload_identity_pool.this[0].name}/subject/${var.k8s_service_account_subject}" : ""
  )
}

resource "google_service_account" "collector" {
  project    = var.project_id
  account_id = var.service_account_id
  lifecycle {
    precondition {
      condition     = local.is_org || !(var.use_custom_role || var.enable_org_posture_role) || can(regex("^[0-9]+$", var.organization_id))
      error_message = "Folder custom roles must be created in their owning organization: set organization_id."
    }
    precondition {
      condition     = var.auth_mode != "gke_wif" || var.gke_service_account_member != ""
      error_message = "gke_service_account_member is required for gke_wif."
    }
    precondition {
      condition     = var.auth_mode != "aws_wif" || (can(regex("^[0-9]{12}$", var.aws_account_id)) && var.aws_role_name != "" && var.aws_region != "")
      error_message = "aws_account_id, aws_role_name and aws_region are required for aws_wif."
    }
    precondition {
      condition     = var.auth_mode != "k8s_oidc" || (var.k8s_oidc_issuer_uri != "" && var.k8s_service_account_subject != "")
      error_message = "k8s_oidc_issuer_uri and k8s_service_account_subject are required."
    }
  }
}
resource "google_organization_iam_custom_role" "collector" {
  count       = var.use_custom_role ? 1 : 0
  org_id      = local.org_id
  role_id     = "graphCollectorReader"
  title       = "Vulngraph collector reader"
  permissions = local.collector_permissions
}
resource "google_organization_iam_custom_role" "posture" {
  count       = var.enable_org_posture_role ? 1 : 0
  org_id      = local.org_id
  role_id     = "graphPostureOrgReader"
  title       = "Vulngraph organization posture reader"
  permissions = local.posture_permissions
}
resource "google_organization_iam_member" "grant" {
  for_each = local.is_org ? local.roles : {}
  org_id   = local.parent_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.collector.email}"
}
resource "google_folder_iam_member" "grant" {
  for_each = local.is_org ? {} : local.roles
  folder   = var.parent
  role     = each.value
  member   = "serviceAccount:${google_service_account.collector.email}"
}
resource "google_iam_workload_identity_pool" "this" {
  count                     = local.uses_pool ? 1 : 0
  project                   = var.project_id
  workload_identity_pool_id = "vulngraph-pool"
}
resource "google_iam_workload_identity_pool_provider" "aws" {
  count                              = var.auth_mode == "aws_wif" ? 1 : 0
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.this[0].workload_identity_pool_id
  workload_identity_pool_provider_id = "aws"
  attribute_mapping = {
    "google.subject"     = "assertion.arn"
    "attribute.aws_role" = "assertion.arn.extract('assumed-role/{role}/')"
  }
  aws { account_id = var.aws_account_id }
}
resource "google_iam_workload_identity_pool_provider" "oidc" {
  count                              = var.auth_mode == "k8s_oidc" ? 1 : 0
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.this[0].workload_identity_pool_id
  workload_identity_pool_provider_id = "oidc"
  attribute_mapping                  = { "google.subject" = "assertion.sub" }
  oidc { issuer_uri = var.k8s_oidc_issuer_uri }
}
resource "google_service_account_iam_member" "workload" {
  count              = var.auth_mode == "sa_only" ? 0 : 1
  service_account_id = google_service_account.collector.name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.identity_member
}
