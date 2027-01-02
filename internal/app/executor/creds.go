package executor

import (
	"context"
	"fmt"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"google.golang.org/api/impersonate"
	"google.golang.org/api/option"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	collectgcp "github.com/vulngraph/vulngraph/internal/collect/gcp"
)

// The executor runs as a DIFFERENT principal from the collector. A
// connector's collection credential is, by construction, the broadest thing
// the platform holds, and its policy was never sized for writes — using it to
// mutate would make the mutation surface whatever that policy happens to
// allow.
//
// The GCP connector identity may mint a token for a distinct execution identity;
// it is never used directly for writes. Every provider path below requires an
// explicitly configured EXECUTION principal and fails
// closed without one (ErrNoExecutionRole): a connector with no separate,
// narrowly-scoped write role cannot mutate anything, no matter what mode it
// is in. Distinctness is checked where the connector names other principals:
// on AWS execute_role_arn must differ from role_arn and readonly_role_arn; on
// Azure execute_client_id must differ from client_id. GCP rejects a configured
// collector service account as the execution account; ambient identities and
// credential-file identities must still be checked by the operator.
const (
	// ConfigExecuteRoleARN is the AWS role the executor assumes. Required for
	// every AWS action; must differ from role_arn and readonly_role_arn.
	ConfigExecuteRoleARN = "execute_role_arn"
	// ConfigExecuteExternalID is the optional sts:ExternalId for that role.
	ConfigExecuteExternalID = "execute_external_id"
	// ConfigExecuteServiceAccount is the GCP service account the executor
	// impersonates. Required for every GCP action.
	ConfigExecuteServiceAccount = "execute_service_account"
	// ConfigExecuteClientID / Secret / TenantID are the Azure service principal
	// the executor authenticates as. Client ID and a secret or certificate are
	// required; the tenant falls back to the connector's tenant_id.
	ConfigExecuteClientID                  = "execute_client_id"
	ConfigExecuteClientSecret              = "execute_client_secret"
	ConfigExecuteClientCertificatePEM      = "execute_client_certificate_pem"
	ConfigExecuteClientCertificatePassword = "execute_client_certificate_password"
	ConfigExecuteTenantID                  = "execute_tenant_id"
)

// executionAWSConfig builds an AWS config for the connector's EXECUTION role.
//
// It starts from the pod's ambient workload identity — deliberately not from the
// connector's static access keys or its collection role — and assumes
// execute_role_arn from there. A connector carrying static credentials therefore
// gains no write path from them. An org child whose hub role trusts a principal
// (hub_role_arn) first assumes that hub role from the ambient identity, since
// the execution role trusts only the hub.
//
// The execution role is assumed just in time for one action (jit.go): with an
// inline session policy allowing only that action's calls on its resource, for
// awsSessionDuration, under a session name that names the action.
func executionAWSConfig(ctx context.Context, c connector.Connector, region string, action Action, params map[string]string) (awssdk.Config, error) {
	if region == "" {
		return awssdk.Config{}, fmt.Errorf("executionAWSConfig: region is required")
	}
	execRole := c.Config[ConfigExecuteRoleARN]
	switch execRole {
	case "":
		return awssdk.Config{}, fmt.Errorf(
			"%w: AWS connector %s has no %s — configure a write-scoped role distinct from the collection role before enabling executor actions",
			ErrNoExecutionRole, c.ID, ConfigExecuteRoleARN)
	case c.Config["role_arn"]:
		return awssdk.Config{}, fmt.Errorf(
			"%w: %s on connector %s is the collection role_arn — the executor must not run with the credentials it collects with",
			ErrNoExecutionRole, ConfigExecuteRoleARN, c.ID)
	case c.Config["readonly_role_arn"]:
		return awssdk.Config{}, fmt.Errorf(
			"%w: %s on connector %s is the readonly_role_arn — that role is the read ceiling and cannot mutate",
			ErrNoExecutionRole, ConfigExecuteRoleARN, c.ID)
	}

	policy, err := awsSessionPolicy(action, params)
	if err != nil {
		return awssdk.Config{}, fmt.Errorf("executionAWSConfig: %w", err)
	}
	base, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return awssdk.Config{}, fmt.Errorf("executionAWSConfig: load ambient config: %w", err)
	}
	if hub := c.Config[connector.OrgKeyHubRoleARN]; hub != "" {
		base.Credentials = awssdk.NewCredentialsCache(stscreds.NewAssumeRoleProvider(
			sts.NewFromConfig(base), hub, func(o *stscreds.AssumeRoleOptions) {
				o.RoleSessionName = "graph-hub"
			}))
	}
	stsClient := sts.NewFromConfig(base)
	base.Credentials = awssdk.NewCredentialsCache(
		stscreds.NewAssumeRoleProvider(stsClient, execRole, func(o *stscreds.AssumeRoleOptions) {
			if ext := c.Config[ConfigExecuteExternalID]; ext != "" {
				o.ExternalID = awssdk.String(ext)
			}
			o.Policy = awssdk.String(policy)
			o.Duration = awsSessionDuration
			o.RoleSessionName = awsSessionName(action)
		}),
	)
	return base, nil
}

// executionGCPOptions builds client options that impersonate the connector's
// EXECUTION service account.
//
// The connector identity is used to impersonate a separate execution account;
// only the resulting execution token is handed to the client.
func executionGCPOptions(ctx context.Context, c connector.Connector, scope string) ([]option.ClientOption, error) {
	sa := c.Config[ConfigExecuteServiceAccount]
	if sa == "" {
		return nil, fmt.Errorf(
			"%w: GCP connector %s has no %s — configure a write-scoped service account for the executor to impersonate",
			ErrNoExecutionRole, c.ID, ConfigExecuteServiceAccount)
	}
	if sa == c.Config["impersonate_service_account"] || collectgcp.ImpersonationURL(sa) == c.Config["service_account_impersonation_url"] {
		return nil, fmt.Errorf("%w: execution service account is the collection identity", ErrNoExecutionRole)
	}
	// Strip collector-SA impersonation so execution authenticates from the base
	// workload identity directly to execute_service_account, never chained
	// through the read-only collector service account.
	baseCfg := make(map[string]string, len(c.Config))
	for k, v := range c.Config {
		baseCfg[k] = v
	}
	delete(baseCfg, "impersonate_service_account")
	delete(baseCfg, "service_account_impersonation_url")
	if baseCfg["auth_mode"] == "workload_identity_aws" || baseCfg["auth_mode"] == "workload_identity_oidc" {
		baseCfg["service_account_impersonation_url"] = collectgcp.ImpersonationURL(sa)
		// Force one token mint so a missing token file or bad WIF config fails
		// at construction time instead of mid-mutation, and reuse that source.
		ts, err := collectgcp.TokenSource(ctx, baseCfg, scope)
		if err != nil {
			return nil, fmt.Errorf("%w: GCP connector %s execution credentials: %w", ErrNoExecutionRole, c.ID, err)
		}
		if _, err := ts.Token(); err != nil {
			return nil, fmt.Errorf("%w: GCP connector %s cannot impersonate %s: %w", ErrNoExecutionRole, c.ID, sa, err)
		}
		opts := []option.ClientOption{option.WithTokenSource(ts)}
		if q := baseCfg["quota_project"]; q != "" {
			opts = append(opts, option.WithQuotaProject(q))
		}
		return opts, nil
	}
	baseOpts, err := collectgcp.ClientOptions(ctx, baseCfg, "https://www.googleapis.com/auth/cloud-platform")
	if err != nil {
		return nil, fmt.Errorf("%w: GCP connector %s base credentials: %w", ErrNoExecutionRole, c.ID, err)
	}
	// google.golang.org/api/impersonate rather than the deprecated
	// option.ImpersonateCredentials: same STS exchange, but it is the supported
	// path and it fails at token-source construction rather than on first call,
	// so a misconfigured execution SA surfaces here instead of mid-mutation.
	ts, err := impersonate.CredentialsTokenSource(ctx, impersonate.CredentialsConfig{
		TargetPrincipal: sa,
		Scopes:          []string{scope},
		Lifetime:        gcpTokenLifetime,
	}, baseOpts...)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: GCP connector %s cannot impersonate %s: %w",
			ErrNoExecutionRole, c.ID, sa, err)
	}
	return []option.ClientOption{option.WithTokenSource(ts)}, nil
}

// executionAzureCredential authenticates as the connector's EXECUTION service
// principal. There is no ambient fallback here on purpose: DefaultAzureCredential
// would silently hand the executor the pod's own (collection) identity, which is
// exactly the collapse this file exists to prevent.
func executionAzureCredential(c connector.Connector) (azcore.TokenCredential, error) {
	clientID := c.Config[ConfigExecuteClientID]
	secret := c.Config[ConfigExecuteClientSecret]
	certPEM := c.Config[ConfigExecuteClientCertificatePEM]
	tenant := c.Config[ConfigExecuteTenantID]
	if tenant == "" {
		tenant = c.Config["tenant_id"]
	}
	switch {
	case clientID == "" || (secret == "" && certPEM == ""):
		return nil, fmt.Errorf(
			"%w: Azure connector %s has no %s and %s or %s — configure a write-scoped service principal for the executor",
			ErrNoExecutionRole, c.ID, ConfigExecuteClientID, ConfigExecuteClientSecret, ConfigExecuteClientCertificatePEM)
	case tenant == "":
		return nil, fmt.Errorf("%w: Azure connector %s has no tenant for the execution principal", ErrNoExecutionRole, c.ID)
	case c.Config["client_id"] != "" && strings.EqualFold(clientID, c.Config["client_id"]):
		return nil, fmt.Errorf(
			"%w: %s on connector %s is the collection client_id — the executor must not run with the credentials it collects with",
			ErrNoExecutionRole, ConfigExecuteClientID, c.ID)
	}
	if certPEM != "" {
		var password []byte
		if p := c.Config[ConfigExecuteClientCertificatePassword]; p != "" {
			password = []byte(p)
		}
		certs, key, err := azidentity.ParseCertificates([]byte(certPEM), password)
		if err != nil {
			return nil, fmt.Errorf("executionAzureCredential: parse execution certificate: %w", err)
		}
		cred, err := azidentity.NewClientCertificateCredential(tenant, clientID, certs, key, nil)
		if err != nil {
			return nil, fmt.Errorf("executionAzureCredential: certificate: %w", err)
		}
		return cred, nil
	}
	cred, err := azidentity.NewClientSecretCredential(tenant, clientID, secret, nil)
	if err != nil {
		return nil, fmt.Errorf("executionAzureCredential: %w", err)
	}
	return cred, nil
}

// missingExecutionPrincipal names the config key a connector lacks for an
// execution principal, or "" when one is configured. A presence check only, so
// the decision panel can say up front that nothing can run; the full
// distinctness checks above still run on the real call.
func missingExecutionPrincipal(c connector.Connector) string {
	switch c.Type {
	case connector.TypeAWS:
		if c.Config[ConfigExecuteRoleARN] == "" {
			return ConfigExecuteRoleARN
		}
	case connector.TypeGCP:
		if c.Config[ConfigExecuteServiceAccount] == "" {
			return ConfigExecuteServiceAccount
		}
	case connector.TypeAzure:
		if c.Config[ConfigExecuteClientID] == "" || (c.Config[ConfigExecuteClientSecret] == "" && c.Config[ConfigExecuteClientCertificatePEM] == "") {
			return ConfigExecuteClientID + "/" + ConfigExecuteClientSecret + " or " + ConfigExecuteClientCertificatePEM
		}
	}
	return ""
}

// ExecutionAccount is executionAccount for readers outside the executor.
func ExecutionAccount(c connector.Connector) string { return executionAccount(c) }

// executionAccount is the account a connector's executor changes run in: the
// AWS account named in the execution role's ARN, the GCP project or the
// Azure subscription (resolve refuses a change aimed at another). Empty when
// the connector does not name one.
func executionAccount(c connector.Connector) string {
	switch c.Type {
	case connector.TypeAWS:
		// arn:<partition>:iam::<account>:role/<name>
		parts := strings.SplitN(c.Config[ConfigExecuteRoleARN], ":", 6)
		if len(parts) == 6 && parts[0] == "arn" && parts[2] == "iam" && len(parts[4]) == 12 && strings.Trim(parts[4], "0123456789") == "" {
			return parts[4]
		}
	case connector.TypeGCP:
		return c.Config["project_id"]
	case connector.TypeAzure:
		return c.Config["subscription_id"]
	}
	return ""
}
