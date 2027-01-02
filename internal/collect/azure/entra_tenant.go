package azure

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armsubscriptions"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/subscription/armsubscription"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// collectTenant assembles the azure_tenant_settings asset (Graph reads plus
// the tenant-level ARM reads: Entra and Intune diagnostic settings, the
// subscription tenant-transfer policy) and returns the per-user Graph facts
// for the subscription joins, plus whether every read completed cleanly for
// reuse across subscriptions in the same tenant. It errors only when the
// tenant or the connector's application cannot be resolved — without them
// there is no asset key to attach anything to.
func collectTenant(ctx context.Context, cred azcore.TokenCredential, cfg map[string]string, subscriptionID string, now time.Time) (asset.Asset, entraFacts, bool, error) {
	tenantID, err := resolveTenantID(ctx, cred, cfg, subscriptionID)
	if err != nil {
		return asset.Asset{}, entraFacts{}, false, fmt.Errorf("collectTenant: %w", err)
	}
	appID, err := resolveAppID(ctx, cred, cfg)
	if err != nil {
		return asset.Asset{}, entraFacts{}, false, fmt.Errorf("collectTenant: %w", err)
	}
	tenant := newSettingsAsset()
	check := &tenantReadCheck{}
	facts := collectEntra(ctx, newGraphClient(cred, &policy.ClientOptions{PerCallPolicies: []policy.Policy{check}}), tenant)
	cacheable := !check.transientFailed

	if armc, err := newARMRestClient(cred, readOnlyARM()); err != nil {
		cacheable = false
		log.FromContext(ctx).Warn().Err(err).Msg("azure tenant ARM client unavailable")
	} else {
		if kv, err := tenantDiagnosticSettings(ctx, armc, aadDiagnosticSettingsPath, entraDiagSettings); err != nil {
			if isTransientTenantReadErr(err) {
				cacheable = false
			}
			logGraphSkip(ctx, "Entra diagnostic settings", err)
		} else {
			tenant.set(kv)
		}
		if kv, err := tenantDiagnosticSettings(ctx, armc, intuneDiagnosticSettingsPath, intuneDiagSettings); err != nil {
			if isTransientTenantReadErr(err) {
				cacheable = false
			}
			logGraphSkip(ctx, "Intune diagnostic settings", err)
		} else {
			tenant.set(kv)
		}
	}
	if kv, err := tenantTransferPolicy(ctx, cred); err != nil {
		if isTransientTenantReadErr(err) {
			cacheable = false
		}
		logGraphSkip(ctx, "subscription tenant policy", err)
	} else {
		tenant.set(kv)
	}
	return tenant.tenantAsset(tenantSettingsKey(tenantID, appID), tenantID, now), facts, cacheable, nil
}

// isTransientTenantReadErr reports whether an optional tenant read failed for
// a transient or transport reason (network, 429, 5xx) rather than a stable
// permission or licence boundary (403/404). Stable denials are safe to cache
// for tenantCacheTTL so multi-subscription tenants do not repeat the same
// Graph/ARM calls on every subscription sync.
func isTransientTenantReadErr(err error) bool {
	code := statusCode(err)
	return code != http.StatusForbidden && code != http.StatusNotFound
}

// tenantReadCheck observes transient Graph failures and malformed responses
// that collectEntra intentionally logs instead of returning. Stable 403/404
// permission or licence denials remain cacheable for tenantCacheTTL.
type tenantReadCheck struct {
	transientFailed bool
	calls           int
}

func (c *tenantReadCheck) Do(req *policy.Request) (*http.Response, error) {
	resp, err := req.Next()
	if err != nil || resp == nil {
		c.transientFailed = true
		return resp, err
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		return resp, nil
	}
	if resp.StatusCode != http.StatusOK {
		c.transientFailed = true
		return resp, nil
	}
	// Also catch malformed JSON and missing list values, which the Graph helpers
	// treat as failed reads even when HTTP itself succeeded.
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		c.transientFailed = true
		return resp, fmt.Errorf("tenant Graph response: %w", readErr)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	c.calls++
	if c.calls >= maxRestPages || !validTenantGraphResponse(req.Raw().URL.Path, body) {
		c.transientFailed = true
	}

	return resp, nil
}

// Validate with the same response shapes as collectEntra, including links that
// listAll would reject before another request reaches the pipeline.
func validTenantGraphResponse(path string, body []byte) bool {
	var target any
	var list bool
	switch {
	case strings.HasSuffix(path, "/identitySecurityDefaultsEnforcementPolicy"):
		target = &struct {
			IsEnabled *bool `json:"isEnabled"`
		}{}
	case strings.HasSuffix(path, "/deviceRegistrationPolicy"):
		target = &struct {
			MultiFactorAuthConfiguration string `json:"multiFactorAuthConfiguration"`
		}{}
	case strings.HasSuffix(path, "/authorizationPolicy"):
		target = &authorizationPolicy{}
	case strings.HasSuffix(path, "/policies"):
		target, list = &restPage[caPolicy]{}, true
	case strings.HasSuffix(path, "/subscribedSkus"):
		target, list = &restPage[subscribedSku]{}, true
	case strings.HasSuffix(path, "/roleAssignments"):
		target, list = &restPage[struct {
			PrincipalID string `json:"principalId"`
		}]{}, true
	case strings.HasSuffix(path, "/users"):
		target, list = &restPage[struct {
			ID                string `json:"id"`
			UserPrincipalName string `json:"userPrincipalName"`
		}]{}, true
	case strings.HasSuffix(path, "/userRegistrationDetails"):
		target, list = &restPage[mfaRecord]{}, true
	default:
		// A nonstandard paging path cannot be attributed safely to a read.
		return false
	}
	if json.Unmarshal(body, target) != nil {
		return false
	}
	if !list {
		return true
	}
	var page struct {
		Value     json.RawMessage `json:"value"`
		ODataNext string          `json:"@odata.nextLink"`
		NextLink  string          `json:"nextLink"`
	}
	if json.Unmarshal(body, &page) != nil || len(page.Value) == 0 || string(page.Value) == "null" {
		return false
	}
	for _, link := range []string{page.ODataNext, page.NextLink} {
		if link != "" && !sameOrigin(link, graphBaseURL) {
			return false
		}
	}
	return true
}

const tenantCacheTTL = 30 * time.Minute

type tenantEntry struct {
	done    chan struct{}
	asset   asset.Asset
	facts   entraFacts
	err     error
	expires time.Time
}

type tenantCache struct {
	mu      sync.Mutex
	entries map[string]*tenantEntry
	now     func() time.Time
	fetch   func(context.Context, azcore.TokenCredential, map[string]string, string, time.Time) (asset.Asset, entraFacts, bool, error)
}

func (c *Collector) cachedTenant(ctx context.Context, cred azcore.TokenCredential, cfg map[string]string, subscriptionID string, seen time.Time) (asset.Asset, entraFacts, error) {
	tenant, err := resolveTenantID(ctx, cred, cfg, subscriptionID)
	if err != nil {
		return asset.Asset{}, entraFacts{}, fmt.Errorf("cachedTenant: %w", err)
	}
	app, err := resolveAppID(ctx, cred, cfg)
	if err != nil {
		return asset.Asset{}, entraFacts{}, fmt.Errorf("cachedTenant: %w", err)
	}
	config := maps.Clone(cfg)
	if config == nil {
		config = make(map[string]string)
	}
	config["tenant_id"], config["client_id"] = tenant, app
	cache := &c.tenantCache
	now := cache.now
	if now == nil {
		now = time.Now
	}
	key := tenantSettingsKey(tenant, app)
	cache.mu.Lock()
	if cache.entries == nil {
		cache.entries = make(map[string]*tenantEntry)
	}
	if e := cache.entries[key]; e != nil {
		if e.done != nil {
			done := e.done
			cache.mu.Unlock()
			select {
			case <-done:
				return copyTenant(e.asset, e.facts, seen, e.err)
			case <-ctx.Done():
				return asset.Asset{}, entraFacts{}, fmt.Errorf("cachedTenant: %w", ctx.Err())
			}
		}
		if now().Before(e.expires) {
			a, f, err := copyTenant(e.asset, e.facts, seen, e.err)
			cache.mu.Unlock()
			return a, f, err
		}
	}
	e := &tenantEntry{done: make(chan struct{})}
	cache.entries[key] = e
	cache.mu.Unlock()
	fetch := cache.fetch
	if fetch == nil {
		fetch = collectTenant
	}
	a, f, complete, err := fetch(ctx, cred, config, subscriptionID, seen)
	cache.mu.Lock()
	e.asset, e.facts, e.err = cloneTenant(a), cloneFacts(f), err
	if complete && err == nil {
		e.expires = now().Add(tenantCacheTTL)
	} else {
		delete(cache.entries, key)
	}
	close(e.done)
	e.done = nil
	result, facts, resultErr := copyTenant(e.asset, e.facts, seen, e.err)
	cache.mu.Unlock()
	return result, facts, resultErr
}

func cloneFacts(f entraFacts) entraFacts {
	return entraFacts{disabledUsers: maps.Clone(f.disabledUsers), mfa: maps.Clone(f.mfa)}
}
func cloneTenant(a asset.Asset) asset.Asset {
	a.Metadata = maps.Clone(a.Metadata)
	a.Tags = maps.Clone(a.Tags)
	return a
}
func copyTenant(a asset.Asset, f entraFacts, seen time.Time, err error) (asset.Asset, entraFacts, error) {
	a = cloneTenant(a)
	a.LastSeen = seen
	return a, cloneFacts(f), err
}

// resolveTenantID prefers the connector's configured tenant and falls back to
// the subscription's home tenant (readable with Reader).
func resolveTenantID(ctx context.Context, cred azcore.TokenCredential, cfg map[string]string, subscriptionID string) (string, error) {
	if t := cfg["tenant_id"]; t != "" {
		return t, nil
	}
	c, err := armsubscriptions.NewClient(cred, readOnlyARM())
	if err != nil {
		return "", fmt.Errorf("resolveTenantID: %w", err)
	}
	sub, err := c.Get(ctx, subscriptionID, nil)
	if err != nil {
		return "", fmt.Errorf("resolveTenantID: %w", err)
	}
	if sub.TenantID == nil || *sub.TenantID == "" {
		return "", fmt.Errorf("resolveTenantID: subscription %s has no tenant id", subscriptionID)
	}
	return *sub.TenantID, nil
}

// tenantSettingsKey is the tenant settings asset's ID and account ID: one per
// tenant AND connector application. Connectors sharing an app registration
// see the same Graph permissions, so they write identical keys; keying by
// tenant alone let connectors with different consent overwrite each other's
// view of the tenant every sweep.
func tenantSettingsKey(tenantID, appID string) string {
	return "azure-tenant:" + strings.ToLower(tenantID) + ":" + strings.ToLower(appID)
}

// resolveAppID is the connector's application (client) ID: the configured
// client_id, else the appid/azp claim of the token the credential issues
// (Workload Identity and other ambient credentials configure no client_id).
func resolveAppID(ctx context.Context, cred azcore.TokenCredential, cfg map[string]string) (string, error) {
	if id := cfg["client_id"]; id != "" {
		return id, nil
	}
	tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: graphScopes})
	if err != nil {
		return "", fmt.Errorf("resolveAppID: %w", err)
	}
	id := tokenAppID(tok.Token)
	if id == "" {
		return "", fmt.Errorf("resolveAppID: token carries no appid/azp claim")
	}
	return id, nil
}

// tokenAppID reads the appid (v1) or azp (v2) claim of a JWT access token the
// credential just issued. The signature is not checked: the token is our own,
// and the claim only names an asset key.
func tokenAppID(jwt string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		AppID string `json:"appid"`
		AZP   string `json:"azp"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return ""
	}
	if c.AppID != "" {
		return c.AppID
	}
	return c.AZP
}

// Tenant-scope diagnostic settings (no SDK module covers these providers).
const (
	aadDiagnosticSettingsPath    = "/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview"
	intuneDiagnosticSettingsPath = "/providers/Microsoft.Intune/diagnosticSettings?api-version=2017-04-01-preview"
)

// tenantDiagSetting is one tenant-scope diagnostic setting.
type tenantDiagSetting struct {
	Properties struct {
		WorkspaceID                 string `json:"workspaceId"`
		StorageAccountID            string `json:"storageAccountId"`
		EventHubAuthorizationRuleID string `json:"eventHubAuthorizationRuleId"`
		Logs                        []struct {
			Category string `json:"category"`
			Enabled  bool   `json:"enabled"`
		} `json:"logs"`
	} `json:"properties"`
}

func tenantDiagnosticSettings(ctx context.Context, c *restClient, path string, render func([]tenantDiagSetting) map[string]string) (map[string]string, error) {
	settings, err := listAll[tenantDiagSetting](ctx, c, path, nil)
	if err != nil {
		return nil, fmt.Errorf("tenantDiagnosticSettings: %w", err)
	}
	return render(settings), nil
}

// entraDiagSettings: the Entra log categories exported anywhere (CIS 6.1.1.7,
// 6.1.1.8 accept any destination).
func entraDiagSettings(settings []tenantDiagSetting) map[string]string {
	return map[string]string{"entra_diag_categories": diagCategories(settings, false)}
}

// intuneDiagSettings: the Intune log categories sent to a Log Analytics
// workspace (CIS 6.1.1.9 names Log Analytics as the destination).
func intuneDiagSettings(settings []tenantDiagSetting) map[string]string {
	return map[string]string{"intune_diag_workspace_categories": diagCategories(settings, true)}
}

func diagCategories(settings []tenantDiagSetting, workspaceOnly bool) string {
	cats := set()
	for _, s := range settings {
		p := s.Properties
		if workspaceOnly && p.WorkspaceID == "" {
			continue
		}
		if p.WorkspaceID == "" && p.StorageAccountID == "" && p.EventHubAuthorizationRuleID == "" {
			continue
		}
		for _, l := range p.Logs {
			if l.Enabled && l.Category != "" {
				cats[l.Category] = struct{}{}
			}
		}
	}
	return strings.Join(sortedKeys(cats), ",")
}

// tenantTransferPolicy reads CIS 5.6: may subscriptions leave or enter this
// tenant. An unset flag is the documented default (not blocked).
func tenantTransferPolicy(ctx context.Context, cred azcore.TokenCredential) (map[string]string, error) {
	c, err := armsubscription.NewPolicyClient(cred, readOnlyARM())
	if err != nil {
		return nil, fmt.Errorf("tenantTransferPolicy: %w", err)
	}
	resp, err := c.GetPolicyForTenant(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("tenantTransferPolicy: %w", err)
	}
	return tenantPolicySettings(resp.Properties), nil
}

func tenantPolicySettings(p *armsubscription.TenantPolicy) map[string]string {
	if p == nil {
		return nil
	}
	return map[string]string{
		"subscriptions_leaving_tenant_blocked":  strconv.FormatBool(p.BlockSubscriptionsLeavingTenant != nil && *p.BlockSubscriptionsLeavingTenant),
		"subscriptions_entering_tenant_blocked": strconv.FormatBool(p.BlockSubscriptionsIntoTenant != nil && *p.BlockSubscriptionsIntoTenant),
	}
}

// Built-in roles that administer a virtual machine (CIS 3.1.1): full control
// of it, or administrator sign-in to its OS.
var privilegedVMRoleGUIDs = map[string]string{
	ownerRoleGUID:                          "Owner",
	"b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
	"9980e02c-c2be-4d73-94e8-173b1dc7cf3c": "Virtual Machine Contributor",
	"1c0163c0-47e6-4577-8991-ea5c82e286e4": "Virtual Machine Administrator Login",
}

// subscriptionEntraJoins renders the subscription facts that need both the
// RBAC listing and Entra user data: disabled users still holding a role (CIS
// 5.3.5) and users with a VM-administering role who are not MFA capable (CIS
// 3.1.1). Each key is written only when every input it reads was fully read.
//
// Group assignments are not expanded (membership needs GroupMember.Read.All
// and transitive reads), so a disabled user or a non-MFA user reaching a role
// only through a group is not reported — stated in the matrix reason.
func subscriptionEntraJoins(l *rbacListing, f entraFacts, vmIDs []string, subscriptionID string) map[string]string {
	if l == nil {
		return nil
	}
	out := map[string]string{}
	subScope := "/subscriptions/" + subscriptionID
	if f.disabledUsers != nil {
		held := set()
		for _, ra := range l.assignments {
			if upn, ok := f.disabledUsers[ra.principalID]; ok && ra.principalType == "User" {
				held[labelUser(upn, ra.principalID)+" ("+roleName(l, ra)+")"] = struct{}{}
			}
		}
		out["disabled_users_with_roles_count"] = strconv.Itoa(len(held))
		out["disabled_users_with_roles"] = sample(sortedKeys(held))
	}
	if f.disabledUsers != nil && f.mfa != nil {
		noMFA := set()
		for _, ra := range l.assignments {
			role, privileged := privilegedVMRoleGUIDs[roleGUID(ra.roleDefID)]
			if !privileged || ra.principalType != "User" || !reachesAnyVM(ra.scope, subScope, vmIDs) {
				continue
			}
			if _, disabled := f.disabledUsers[ra.principalID]; disabled {
				continue
			}
			r, known := f.mfa[ra.principalID]
			if !known || r.IsMfaCapable {
				continue // a user missing from the report is unknown, not a gap
			}
			noMFA[labelUser(r.UserPrincipalName, ra.principalID)+" ("+role+")"] = struct{}{}
		}
		out["privileged_vm_users_without_mfa_count"] = strconv.Itoa(len(noMFA))
		out["privileged_vm_users_without_mfa"] = sample(sortedKeys(noMFA))
	}
	return out
}

// reachesAnyVM reports whether an assignment at scope applies to at least one
// collected VM: it is at or above the subscription, or a prefix of a VM's
// resource ID (its resource group or the VM itself).
func reachesAnyVM(scope, subScope string, vmIDs []string) bool {
	if len(vmIDs) == 0 {
		return false
	}
	if coversSubscription(scope, subScope) {
		return true
	}
	s := strings.ToLower(strings.TrimSuffix(scope, "/"))
	for _, id := range vmIDs {
		v := strings.ToLower(id)
		if v == s || strings.HasPrefix(v, s+"/") {
			return true
		}
	}
	return false
}

func labelUser(upn, id string) string {
	if upn != "" {
		return upn
	}
	return id
}

func roleName(l *rbacListing, ra roleAssignment) string {
	if d, ok := l.defs[ra.roleDefID]; ok && d.name != "" {
		return d.name
	}
	return roleGUID(ra.roleDefID)
}
