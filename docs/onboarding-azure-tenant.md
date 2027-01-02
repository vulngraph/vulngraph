# Onboarding an Azure tenant

An `azure_tenant` connector discovers subscriptions and manages an `azure`
connector for each in-scope subscription. Child connectors do not copy secrets
or certificates: they read the parent connector's authentication settings in
memory when used.

## 1. Deploy the identity and grants

Use [`deploy/terraform/azure-tenant`](../deploy/terraform/azure-tenant) with
`tenant_id`. Configure both the `azuread` and `azurerm` providers for that
tenant. The module assigns `Reader` at the chosen management group; optional
`management_group_id` selects it, otherwise the tenant ID is used as the root
management-group ID. Verify the group exists and the identity can list the
subscriptions in scope. `enable_key_vault_reader` and `enable_acr_pull` add
separate optional roles; review their access before enabling them.

For Entra ID checks, `enable_entra_graph_permissions` assigns Microsoft Graph
application roles `Policy.Read.All`, `Policy.Read.DeviceConfiguration`,
`AuditLog.Read.All`, `User.Read.All`, `RoleManagement.Read.Directory` and
`Organization.Read.All`. These require authority to grant application
permissions. See [Azure permissions](iam/azure-permissions.md) for the calls and
what remains unknown without the grants.

The module's `auth_mode` values differ from the connector's:

| Runtime | Module `auth_mode` | Connector `auth_mode` | Setup |
|---|---|---|---|
| AKS Workload Identity or VM managed identity | `none` | `ambient` | Configure the runtime identity and grant that identity the required access. Use `use_existing_service_principal` and its object ID when the runtime identity already exists. The default Azure credential chain supplies it. |
| Service principal with secret | `client_secret` | `client_secret` | Enter `tenant_id`, `client_id` and `client_secret`. Set a secret expiry and rotate it. |
| Service principal with certificate | `none` | `client_certificate` | Register the certificate separately; enter `tenant_id`, `client_id`, `client_certificate_pem` and, if needed, `client_certificate_password`. |
| Kubernetes OIDC federation | `federated_oidc` | `workload_identity_oidc` | Set `oidc_issuer` and `oidc_subject` to the Kubernetes issuer and service-account subject. Project a token for `api://AzureADTokenExchange` at `oidc_token_file`. |

For multiple tenants, create the application with `multi_tenant=true` in its
home tenant. In each other tenant provision its service principal, run the
module with `use_existing_service_principal=true` and
`existing_service_principal_object_id`, and grant that principal access there.
The module does not add a federated credential to an existing application;
configure it separately on the application. For an existing principal in
`client_secret` mode supply `existing_client_secret`. The module's
`vulngraph_connector_config` output is sensitive and may contain the secret;
protect Terraform state and output accordingly. Certificate setup is separate
from the module, so replace its `ambient` output with the certificate fields.

## 2. Create the connector

In Settings → Connectors → Add connector choose `azure_tenant`. Enter
`tenant_id`, the chosen `auth_mode`, and its identity fields. Set optional
`management_group_id` to restrict discovery to that management group.
`execute_client_id` and `execute_client_secret` optionally identify a separate
execution principal. See [Connecting your accounts](connecting.md#azure) for
the fields.

Optional comma-separated `include_subscriptions`, `exclude_subscriptions`,
`include_management_groups` and `exclude_management_groups` filter members.
Use subscription UUIDs and management-group IDs. Excludes win; when includes are
set, a subscription must match an include. Management-group filters use its
ancestor path.

## 3. Test and discover

Click **Test connection** to check the identity, subscription listing and
sample subscription reads. The report names failed steps and causes. Click
**Sync now** to discover subscriptions; **Subscriptions** shows members and
child health. A failed discovery is not an empty subscription list.
