package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"
)

func anyPresent(config map[string]string, keys []string) bool {
	for _, k := range keys {
		if config[k] != "" {
			return true
		}
	}
	return false
}

func (s *Service) WithGCPOrgDiscoverer(d OrgDiscoverer) *Service      { s.gcpOrg = d; return s }
func (s *Service) WithAzureTenantDiscoverer(d OrgDiscoverer) *Service { s.azureTenant = d; return s }
func (s *Service) discovererFor(t Type) OrgDiscoverer {
	switch t {
	case TypeAWSOrg:
		return s.org
	case TypeGCPOrg:
		return s.gcpOrg
	case TypeAzureTenant:
		return s.azureTenant
	}
	return nil
}

var (
	cloudParentPattern  = regexp.MustCompile(`^(organizations|folders)/[0-9]+$`)
	cloudFolderPattern  = regexp.MustCompile(`^(folders/)?[0-9]+$`)
	cloudProjectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	cloudUUIDPattern    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func validateConnectorAuthAndOrgConfig(t Type, cfg map[string]string) error {
	require := func(keys ...string) error {
		for _, key := range keys {
			if cfg[key] == "" {
				return fmt.Errorf("%w: %s is required for auth_mode %q", ErrInvalidConfig, key, cfg["auth_mode"])
			}
		}
		return nil
	}
	switch t {
	case TypeGCP, TypeGCPOrg:
		switch cfg[GCPKeyAuthMode] {
		case "", "ambient":
			for _, key := range []string{GCPKeySAJSON, GCPKeyWIFAudience, GCPKeySAImpersonationURL, GCPKeyOIDCTokenFile} {
				if cfg[key] != "" {
					return fmt.Errorf("%w: %s requires an explicit auth_mode (not ambient)", ErrInvalidConfig, key)
				}
			}
		case "workload_identity_aws":
			if err := require(GCPKeyWIFAudience); err != nil {
				return err
			}
		case "workload_identity_oidc":
			if err := require(GCPKeyWIFAudience); err != nil {
				return err
			}
		case "service_account_json":
			if err := require(GCPKeySAJSON); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: unsupported GCP auth_mode", ErrInvalidConfig)
		}
		if v := cfg[GCPKeySAJSON]; v != "" && !json.Valid([]byte(v)) {
			return fmt.Errorf("%w: service_account_json must be valid JSON", ErrInvalidConfig)
		}
		if cfg[GCPKeyExecuteSA] != "" && cfg[GCPKeyExecuteSA] == cfg[GCPKeyImpersonateSA] {
			return fmt.Errorf("%w: execute and collector service accounts must differ", ErrInvalidConfig)
		}
		if t == TypeGCPOrg {
			if !cloudParentPattern.MatchString(cfg[GCPOrgKeyParent]) {
				return fmt.Errorf("%w: parent must be organizations/<id> or folders/<id>", ErrInvalidConfig)
			}
			for _, key := range []string{GCPOrgKeyIncludeFolders, GCPOrgKeyExcludeFolders, GCPOrgKeyIncludeProjects, GCPOrgKeyExcludeProjects} {
				pattern := cloudProjectPattern
				if key == GCPOrgKeyIncludeFolders || key == GCPOrgKeyExcludeFolders {
					pattern = cloudFolderPattern
				}
				for _, v := range splitList(cfg[key]) {
					if !pattern.MatchString(v) {
						return fmt.Errorf("%w: invalid %s value %q", ErrInvalidConfig, key, v)
					}
				}
			}
			for _, v := range splitList(cfg[GCPOrgKeyExcludeProjectPatterns]) {
				if _, err := regexp.Compile(v); err != nil {
					return fmt.Errorf("%w: invalid exclude_project_patterns: %v", ErrInvalidConfig, err)
				}
			}
		}
	case TypeAzure, TypeAzureTenant:
		if t == TypeAzureTenant {
			for _, key := range []string{AzureKeyTenantID, AzureKeyClientID, AzureKeyExecuteClientID} {
				if v := cfg[key]; v != "" && !cloudUUIDPattern.MatchString(v) {
					return fmt.Errorf("%w: %s must be a UUID", ErrInvalidConfig, key)
				}
			}
		}
		switch cfg[AzureKeyAuthMode] {
		case "":
		case "ambient":
			for _, key := range []string{AzureKeyClientSecret, AzureKeyClientCertPEM, AzureKeyOIDCTokenFile} {
				if cfg[key] != "" {
					return fmt.Errorf("%w: %s requires an explicit auth_mode (not ambient)", ErrInvalidConfig, key)
				}
			}
		case "client_secret":
			if err := require(AzureKeyTenantID, AzureKeyClientID, AzureKeyClientSecret); err != nil {
				return err
			}
		case "client_certificate":
			if err := require(AzureKeyTenantID, AzureKeyClientID, AzureKeyClientCertPEM); err != nil {
				return err
			}
		case "workload_identity_oidc":
			if err := require(AzureKeyTenantID, AzureKeyClientID); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: unsupported Azure auth_mode", ErrInvalidConfig)
		}
		if cfg[AzureKeyExecuteClientID] != "" && strings.EqualFold(cfg[AzureKeyExecuteClientID], cfg[AzureKeyClientID]) {
			return fmt.Errorf("%w: execute and collector client IDs must differ", ErrInvalidConfig)
		}
		for _, key := range []string{AzureTenantKeyIncludeSubscriptions, AzureTenantKeyExcludeSubscriptions} {
			for _, v := range splitList(cfg[key]) {
				if !cloudUUIDPattern.MatchString(v) {
					return fmt.Errorf("%w: invalid %s UUID %q", ErrInvalidConfig, key, v)
				}
			}
		}
	}
	return nil
}

var gcpAuthKeys = []string{GCPKeyAuthMode, GCPKeyWIFAudience, GCPKeySAImpersonationURL, GCPKeyImpersonateSA, GCPKeyAWSRegion, GCPKeyOIDCTokenFile, GCPKeySAJSON, GCPKeyQuotaProject, GCPKeyExecuteSA}
var azureAuthKeys = []string{AzureKeyAuthMode, AzureKeyTenantID, AzureKeyClientID, AzureKeyClientSecret, AzureKeyClientCertPEM, AzureKeyClientCertPassword, AzureKeyOIDCTokenFile, AzureKeyExecuteClientID, AzureKeyExecuteClientSecret, AzureKeyExecuteClientCertPEM, AzureKeyExecuteClientCertPassword}

func checkCloudChildConfig(t Type, cfg map[string]string) error {
	if err := checkChildConfig(cfg); err != nil {
		return err
	}
	var keys []string
	switch t {
	case TypeGCP:
		keys = []string{GCPKeySAJSON, GCPKeyWIFAudience, GCPKeySAImpersonationURL, GCPKeyOIDCTokenFile, GCPKeyAuthMode}
	case TypeAzure:
		keys = []string{AzureKeyClientSecret, AzureKeyClientCertPEM, AzureKeyClientCertPassword, AzureKeyOIDCTokenFile, AzureKeyAuthMode, AzureKeyExecuteClientSecret, AzureKeyExecuteClientCertPEM, AzureKeyExecuteClientCertPassword}
	}
	for _, k := range keys {
		if cfg[k] != "" {
			return fmt.Errorf("%w: %s", ErrChildStoresSecret, k)
		}
	}
	return nil
}

func (s *Service) resolveAnyManagedChild(ctx context.Context, c *Connector) error {
	if c.Config[ChildKeyOrgConnectorID] == "" || (c.Type != TypeGCP && c.Type != TypeAzure) {
		return s.resolveManagedChild(ctx, c)
	}
	parent, err := s.getStored(ctx, c.Config[ChildKeyOrgConnectorID])
	if errors.Is(err, ErrNotFound) {
		return fmt.Errorf("resolveChild: %w", ErrOrgParentMissing)
	}
	if err != nil {
		return fmt.Errorf("resolveChild: %w", err)
	}
	if !parent.Type.IsOrg() || parent.Type.ChildType() != c.Type {
		return fmt.Errorf("resolveChild: %w", ErrOrgParentMissing)
	}
	out := maps.Clone(c.Config)
	keys := gcpAuthKeys
	if c.Type == TypeAzure {
		keys = azureAuthKeys
	}
	for _, k := range keys {
		delete(out, k)
		if parent.Config[k] != "" {
			out[k] = parent.Config[k]
		}
	}
	c.Config, c.InheritedEnvironment = out, parent.Environment
	return nil
}

func childAccountID(t Type, cfg map[string]string) string {
	switch t {
	case TypeAWS:
		return awsAccountID(cfg)
	case TypeGCP:
		return cfg["project_id"]
	case TypeAzure:
		return strings.ToLower(cfg["subscription_id"])
	}
	return ""
}

func parseCloudOrgFilters(t Type, cfg map[string]string) orgFilters {
	if t == TypeAWSOrg {
		return parseOrgFilters(cfg)
	}
	translated := map[string]string{}
	if t == TypeGCPOrg {
		translated[OrgKeyIncludeAccounts] = cfg[GCPOrgKeyIncludeProjects]
		translated[OrgKeyExcludeAccounts] = cfg[GCPOrgKeyExcludeProjects]
		translated[OrgKeyIncludeOUs] = cfg[GCPOrgKeyIncludeFolders]
		translated[OrgKeyExcludeOUs] = cfg[GCPOrgKeyExcludeFolders]
	} else {
		translated[OrgKeyIncludeAccounts] = cfg[AzureTenantKeyIncludeSubscriptions]
		translated[OrgKeyExcludeAccounts] = cfg[AzureTenantKeyExcludeSubscriptions]
		translated[OrgKeyIncludeOUs] = cfg[AzureTenantKeyIncludeManagementGroups]
		translated[OrgKeyExcludeOUs] = cfg[AzureTenantKeyExcludeManagementGroups]
	}
	if t == TypeAzureTenant {
		for k, v := range translated {
			translated[k] = strings.ToLower(v)
		}
	}
	f := parseOrgFilters(translated)
	if t == TypeGCPOrg {
		for _, set := range []map[string]bool{f.includeOUs, f.excludeOUs} {
			for folder := range set {
				if strings.HasPrefix(folder, "folders/") {
					set[strings.TrimPrefix(folder, "folders/")] = true
				} else {
					set["folders/"+folder] = true
				}
			}
		}
	}
	if t == TypeGCPOrg {
		for _, v := range splitList(cfg[GCPOrgKeyExcludeProjectPatterns]) {
			if r, err := regexp.Compile(v); err == nil {
				f.excludePatterns = append(f.excludePatterns, r)
			}
		}
	}
	return f
}

func planCloudAccount(t Type, f orgFilters, d *DiscoveredAccount) (OrgAccountStatus, string, childAction) {
	if t == TypeAWSOrg || d == nil {
		return planAccount(f, d)
	}
	switch t {
	case TypeGCPOrg:
		switch d.State {
		case "ACTIVE":
		case "DELETE_REQUESTED":
			return OrgAccountClosed, "project deletion requested", childDisable
		default:
			return OrgAccountUnknown, fmt.Sprintf("unknown project state %q", d.State), childKeep
		}
	case TypeAzureTenant:
		switch d.State {
		case "Enabled":
		case "Disabled", "Deleted", "Warned", "PastDue":
			return OrgAccountSuspended, fmt.Sprintf("subscription state %s", d.State), childDisable
		default:
			return OrgAccountUnknown, fmt.Sprintf("unknown subscription state %q", d.State), childKeep
		}
	}
	account := *d
	if t == TypeAzureTenant {
		account.ID = strings.ToLower(account.ID)
		account.OUPath = append([]string(nil), account.OUPath...)
		for i := range account.OUPath {
			account.OUPath[i] = strings.ToLower(account.OUPath[i])
		}
	}
	in, known := f.inScope(account)
	if !known {
		return OrgAccountUnknown, "ancestor path unavailable", childKeep
	}
	if !in {
		return OrgAccountExcluded, "out of scope", childDisable
	}
	return OrgAccountActive, "", childEnsure
}
