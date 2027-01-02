# Onboarding a GCP organization or folder

A `gcp_org` connector discovers projects under an organization or folder and
manages a `gcp` connector for each in-scope project. Child connectors do not
copy credentials: they read the parent connector's authentication settings in
memory when used.

## 1. Deploy the identity and grants

Use [`deploy/terraform/gcp-org`](../deploy/terraform/gcp-org) with `parent` set
to `organizations/<id>` or `folders/<id>`, and `project_id` set to the project
hosting the collector service account. The module creates the service account,
grants collector and security-reviewer roles on the parent and can create
organization custom roles. For a folder parent, set `organization_id` when
using the default custom or posture roles. Review the module variables and
[GCP permissions](iam/gcp-cspm-permissions.md) before applying.

The module's `auth_mode` values are not the connector's values:

| Runtime | Module `auth_mode` | Connector `auth_mode` | Setup |
|---|---|---|---|
| GKE Workload Identity | `gke_wif` | `ambient` | Set `gke_service_account_member`; bind the Kubernetes service account and configure the pods to use the collector identity. |
| ECS Fargate, EKS or EC2 | `aws_wif` | `workload_identity_aws` | Set `aws_account_id`, `aws_role_name` and `aws_region`; the AWS task, pod or instance role exchanges its credentials with the pool. |
| Non-GKE Kubernetes OIDC | `k8s_oidc` | `workload_identity_oidc` | Set `k8s_oidc_issuer_uri` and `k8s_service_account_subject`, and project a token with an audience accepted by the provider into the pod. |
| Service-account key fallback | `sa_only` | `service_account_json` | Create a service-account key separately and store its JSON on the connector. The module does not create a key. |

The `vulngraph_connector_config` output supplies the parent and federation
settings. For `sa_only`, its ambient output is not a key: set
`auth_mode=service_account_json` and supply `service_account_json` yourself.
For GKE, the output includes `impersonate_service_account`; the ambient source
identity must be allowed to impersonate that service account. If the pod already
uses the collector service account directly, omit the impersonation setting.
For OIDC, mount the token at the output's `oidc_token_file` or change the field.
Both WIF modes require `workload_identity_audience`; they can use either
`service_account_impersonation_url` or `impersonate_service_account`.

## 2. Create the connector

In Settings → Connectors → Add connector choose `gcp_org`. Enter `parent`, the
selected `auth_mode`, and its fields. Optional `quota_project` selects the
quota project; `execute_service_account` identifies a separate execution
service account. Authentication fields are described in [Connecting your
accounts](connecting.md#gcp).

Optional comma-separated `include_folders`, `exclude_folders`,
`include_projects` and `exclude_projects` limit discovery. Folder filters use
folder IDs (with or without `folders/`); project filters use project IDs.
`exclude_project_patterns` takes comma-separated regular expressions, for
example `^sys-`. Excludes win; when includes are set, a project must match an
include. Nested folder ancestry is used for folder filters.

## 3. Test and discover

Click **Test connection** to check the identity, project listing and sample
project reads. The report names failed steps and causes. Click **Sync now** to
discover projects; **Projects** shows discovered members and child health.
Check the identity's grants and API availability if a read fails. A failed
discovery is not an empty project list.
