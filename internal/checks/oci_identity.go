package checks

import (
	"strconv"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ociNumber reads a numeric metadata value; ok is false for an absent or
// unreadable one, which no check may treat as a measurement.
func ociNumber(a asset.Asset, key string) (int, bool) {
	n, err := strconv.Atoi(a.Metadata[key])
	return n, err == nil
}

func ociIdentityChecks() []Check {
	return []Check{
		Check{
			ID: "oci-iam-non-admin-manage-all-resources", Title: "A group other than Administrators can manage every resource in the tenancy",
			Description: "A tenancy-wide policy statement lets a principal other than the Administrators group manage all-resources, so that principal holds administrator power without being administered as one (CIS OCI 1.2). Statements with a where-clause are not counted.",
			Remediation: "Replace the statement with grants scoped to the services and compartments the group needs, and keep manage all-resources for the Administrators group only.",
			Type:        "misconfiguration", Severity: finding.SeverityHigh, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool { return a.Metadata["all_resources_manage_principals"] != "" },
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"principals": a.Metadata["all_resources_manage_principals"]}
			},
		},
		Check{
			ID: "oci-iam-admins-can-modify-tenancy-admins", Title: "IAM administrators can change the Administrators group",
			Description: "A tenancy-wide policy statement lets a principal other than Administrators use or manage groups, users, identity-family or all-resources without a where-clause that excludes the Administrators group by name (target.group.name != 'Administrators'), so it can add itself to that group (CIS OCI 1.3). The same exclusion by the Administrators group id also counts. A clause that only mentions the target group, compares it with =, sits inside an any list or cannot be interpreted does not exclude it, so the statement is reported.",
			Remediation: "Add a condition such as `where target.group.name != 'Administrators'` to the statement, or narrow it to the identity resources the group must manage.",
			Type:        "misconfiguration", Severity: finding.SeverityHigh, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool { return a.Metadata["admin_group_update_principals"] != "" },
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"principals": a.Metadata["admin_group_update_principals"]}
			},
		},
		Check{
			ID: "oci-iam-password-too-short", Title: "IAM password policy allows passwords shorter than 14 characters",
			Description: "The tenancy authentication policy sets a minimum password length below 14 (CIS OCI 1.4). Identity domain password policies are not read.",
			Remediation: "Raise the minimum password length to 14 or more in the tenancy authentication policy, and in each identity domain's password policy.",
			Type:        "misconfiguration", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool {
				n, ok := ociNumber(a, "password_min_length")
				return ok && n < ociMinPasswordLength
			},
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"minimum_length": a.Metadata["password_min_length"]}
			},
		},
		Check{
			ID: "oci-iam-password-no-numeric-or-special", Title: "IAM password policy requires neither a number nor a special character",
			Description: "The tenancy authentication policy requires neither a numeric nor a special character in passwords (CIS OCI 1.4). Identity domain password policies are not read.",
			Remediation: "Require at least one numeric or special character in the tenancy authentication policy, and in each identity domain's password policy.",
			Type:        "misconfiguration", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool { return a.Metadata["password_numeric_or_special_required"] == "false" },
		},
		Check{
			ID: "oci-user-no-mfa", Title: "IAM user with a console password has no MFA",
			Description: "A user can sign in to the console with a password and has not activated multi-factor authentication (CIS OCI 1.7). Federated users are not excluded: the user object does not show that a federated user has no local console password, so the console password capability decides.",
			Remediation: "Have the user enroll an MFA device in the console (My profile, Multi-factor authentication), or remove the console password capability from service accounts.",
			Type:        "misconfiguration", Severity: finding.SeverityHigh, Provider: asset.ProviderOCI, AssetType: ociUserType,
			Violates: func(a asset.Asset) bool {
				return a.Metadata["console_password"] == "true" && a.Metadata["mfa_activated"] == "false"
			},
		},
		Check{
			ID: "oci-user-api-key-old", Title: "IAM user API key is older than 90 days",
			Description: "An active API signing key was created more than 90 days ago (CIS OCI 1.8), counted to the second: 90 days and one hour is overdue. A long-lived key widens the window in which a leaked private key is usable.",
			Remediation: "Upload a new API key for the user, move clients to it and delete the old key.",
			Type:        "hygiene", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: ociUserType,
			Violates: func(a asset.Asset) bool { return a.Metadata["api_key_overdue"] == "true" },
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"oldest_key_age_days": a.Metadata["api_key_max_age_days"]}
			},
		},
		Check{
			ID: "oci-user-secret-key-old", Title: "IAM user customer secret key is older than 90 days",
			Description: "An active customer secret key (S3-compatible credential) was created more than 90 days ago (CIS OCI 1.9).",
			Remediation: "Create a new customer secret key, move clients to it and delete the old key.",
			Type:        "hygiene", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: ociUserType,
			Violates: func(a asset.Asset) bool { return a.Metadata["secret_key_overdue"] == "true" },
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"oldest_key_age_days": a.Metadata["secret_key_max_age_days"]}
			},
		},
		Check{
			ID: "oci-user-auth-token-old", Title: "IAM user auth token is older than 90 days",
			Description: "An active auth token was created more than 90 days ago (CIS OCI 1.10).",
			Remediation: "Generate a new auth token, move clients to it and delete the old token.",
			Type:        "hygiene", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: ociUserType,
			Violates: func(a asset.Asset) bool { return a.Metadata["auth_token_overdue"] == "true" },
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"oldest_token_age_days": a.Metadata["auth_token_max_age_days"]}
			},
		},
		Check{
			ID: "oci-admin-user-api-key", Title: "Tenancy administrator has an API key",
			Description: "A member of the Administrators group holds an active API signing key (CIS OCI 1.12). A leaked key then carries full tenancy control with no console sign-in or MFA in the way.",
			Remediation: "Delete the API keys of administrator users and use a dedicated, least-privilege user or instance principal for automation.",
			Type:        "misconfiguration", Severity: finding.SeverityHigh, Provider: asset.ProviderOCI, AssetType: ociUserType,
			Violates: func(a asset.Asset) bool {
				n, ok := ociNumber(a, "api_key_count")
				return a.Metadata["tenancy_admin"] == "true" && ok && n > 0
			},
		},
		Check{
			ID: "oci-user-multiple-api-keys", Title: "IAM user has more than one active API key",
			Description: "The user holds more than one active API signing key (CIS OCI 1.17), which usually means a rotation left the old key behind.",
			Remediation: "Delete the API keys that are no longer in use so each user keeps a single active key.",
			Type:        "hygiene", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociUserType,
			Violates: func(a asset.Asset) bool {
				n, ok := ociNumber(a, "api_key_count")
				return ok && n > 1
			},
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"active_keys": a.Metadata["api_key_count"]}
			},
		},
	}
}
