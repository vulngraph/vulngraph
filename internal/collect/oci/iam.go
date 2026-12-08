package oci

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/identity"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const userType = "oci_user"

// adminGroupID returns the OCID of the tenancy Administrators group.
func adminGroupID(ctx context.Context, c identity.IdentityClient, tenancy string) (string, error) {
	var id string
	req := identity.ListGroupsRequest{CompartmentId: &tenancy}
	err := networkPages(func(page *string) (*string, error) {
		req.Page = page
		r, err := c.ListGroups(ctx, req)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing group list")
		}
		for _, g := range r.Items {
			if g.Id != nil && g.Name != nil && strings.EqualFold(*g.Name, "Administrators") && g.LifecycleState == identity.GroupLifecycleStateActive {
				id = *g.Id
			}
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return "", fmt.Errorf("list groups: %w", err)
	}
	if id == "" {
		return "", fmt.Errorf("the Administrators group was not found")
	}
	return id, nil
}

// policyEvidence reads the root compartment's policies, where tenancy-wide
// statements live, and reports who holds the grants CIS 1.2 and 1.3 forbid.
func policyEvidence(ctx context.Context, c identity.IdentityClient, tenancy, adminID string) (map[string]string, error) {
	var statements []string
	req := identity.ListPoliciesRequest{CompartmentId: &tenancy}
	err := networkPages(func(page *string) (*string, error) {
		req.Page = page
		r, err := c.ListPolicies(ctx, req)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing policy list")
		}
		for _, p := range r.Items {
			if p.LifecycleState == identity.PolicyLifecycleStateActive {
				statements = append(statements, p.Statements...)
			}
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list policies: %w", err)
	}
	unrestricted, adminUpdate := policyGrants(statements, adminID)
	return map[string]string{
		"all_resources_manage_principals": strings.Join(unrestricted, ","),
		"admin_group_update_principals":   strings.Join(adminUpdate, ","),
	}, nil
}

// passwordPolicy reads the tenancy authentication policy. The complexity key is
// written only when the policy states both character requirements, or one of
// them is true.
func passwordPolicy(ctx context.Context, c identity.IdentityClient, tenancy string) (map[string]string, error) {
	r, err := c.GetAuthenticationPolicy(ctx, identity.GetAuthenticationPolicyRequest{CompartmentId: &tenancy})
	if err != nil {
		return nil, fmt.Errorf("get authentication policy: %w", err)
	}
	p := r.PasswordPolicy
	if p == nil || p.MinimumPasswordLength == nil {
		return nil, fmt.Errorf("authentication policy has no minimum password length")
	}
	meta := map[string]string{"password_min_length": strconv.Itoa(*p.MinimumPasswordLength)}
	numeric, special := p.IsNumericCharactersRequired, p.IsSpecialCharactersRequired
	switch {
	case (numeric != nil && *numeric) || (special != nil && *special):
		meta["password_numeric_or_special_required"] = "true"
	case numeric != nil && special != nil:
		meta["password_numeric_or_special_required"] = "false"
	}
	return meta, nil
}

// principalNameTagValue is the tag default value that records the creating
// principal on new resources.
const principalNameTagValue = "${iam.principal.name}"

// tagDefaultEvidence counts the active tag defaults of the root compartment
// whose value is the principal name variable.
func tagDefaultEvidence(ctx context.Context, c identity.IdentityClient, tenancy string) (map[string]string, error) {
	n := 0
	req := identity.ListTagDefaultsRequest{CompartmentId: &tenancy, LifecycleState: identity.TagDefaultSummaryLifecycleStateActive}
	err := networkPages(func(page *string) (*string, error) {
		req.Page = page
		r, err := c.ListTagDefaults(ctx, req)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing tag default list")
		}
		for _, d := range r.Items {
			if d.LifecycleState == identity.TagDefaultSummaryLifecycleStateActive && d.Value != nil && strings.TrimSpace(*d.Value) == principalNameTagValue {
				n++
			}
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list tag defaults: %w", err)
	}
	return map[string]string{"tag_default_principal_name_count": strconv.Itoa(n)}, nil
}

func adminMembers(ctx context.Context, c identity.IdentityClient, tenancy, groupID string) (map[string]bool, error) {
	members := map[string]bool{}
	req := identity.ListUserGroupMembershipsRequest{CompartmentId: &tenancy, GroupId: &groupID}
	err := networkPages(func(page *string) (*string, error) {
		req.Page = page
		r, err := c.ListUserGroupMemberships(ctx, req)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing membership list")
		}
		for _, m := range r.Items {
			if m.UserId != nil && m.LifecycleState == identity.UserGroupMembershipLifecycleStateActive {
				members[*m.UserId] = true
			}
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list administrator memberships: %w", err)
	}
	return members, nil
}

// readUsers returns one asset per active IAM user. Each credential family is
// written only from a successful read: a denied or failed read leaves its keys
// absent and reports partial, never a count of zero.
func readUsers(ctx context.Context, c identity.IdentityClient, cfg map[string]string, admins map[string]bool, now time.Time) ([]asset.Asset, bool, error) {
	tenancy := cfg["tenancy_id"]
	var out []asset.Asset
	partial := false
	req := identity.ListUsersRequest{CompartmentId: &tenancy}
	err := networkPages(func(page *string) (*string, error) {
		req.Page = page
		r, err := c.ListUsers(ctx, req)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing user list")
		}
		for _, u := range r.Items {
			if u.Id == nil || *u.Id == "" || u.LifecycleState != identity.UserLifecycleStateActive {
				continue
			}
			a, ok := userAsset(ctx, c, cfg, u, admins, now)
			partial = partial || !ok
			out = append(out, a)
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, false, fmt.Errorf("list users: %w", err)
	}
	return out, partial, nil
}

func userAsset(ctx context.Context, c identity.IdentityClient, cfg map[string]string, u identity.User, admins map[string]bool, now time.Time) (asset.Asset, bool) {
	meta := map[string]string{"local": strconv.FormatBool(u.IdentityProviderId == nil || *u.IdentityProviderId == "")}
	if u.Capabilities != nil && u.Capabilities.CanUseConsolePassword != nil {
		meta["console_password"] = strconv.FormatBool(*u.Capabilities.CanUseConsolePassword)
	}
	if u.IsMfaActivated != nil {
		meta["mfa_activated"] = strconv.FormatBool(*u.IsMfaActivated)
	}
	if admins != nil {
		meta["tenancy_admin"] = strconv.FormatBool(admins[*u.Id])
	}
	ok := true
	for read, load := range map[string]func(context.Context, identity.IdentityClient, string, time.Time, map[string]string) error{
		"API keys": apiKeyEvidence, "customer secret keys": secretKeyEvidence, "auth tokens": authTokenEvidence,
	} {
		if err := load(ctx, c, *u.Id, now, meta); err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("read", read).Msg("OCI user credential read incomplete")
			ok = false
		}
	}
	name := *u.Id
	if u.Name != nil && *u.Name != "" {
		name = *u.Name
	}
	return asset.Asset{ID: *u.Id, Name: name, Type: userType, Provider: asset.ProviderOCI, AccountID: cfg["tenancy_id"], Region: "global", Metadata: meta, LastSeen: now, DiscoveredAt: now}, ok
}

func ageDays(t *common.SDKTime, now time.Time) (int, bool) {
	if t == nil {
		return 0, false
	}
	return int(now.Sub(t.Time) / (24 * time.Hour)), true
}

// credentialMaxAge is the rotation window CIS asks of user credentials. A
// credential is overdue only once it is strictly older than the window, to the
// second; the whole-day age beside it is for display.
const credentialMaxAge = 90 * 24 * time.Hour

// credentialAges folds a user's active credentials into a count, the age in
// days of the oldest and whether any is older than limit. An undated
// credential makes the whole read unusable.
func credentialAges(created []*common.SDKTime, now time.Time, limit time.Duration) (count, oldest int, overdue, ok bool) {
	for _, t := range created {
		d, dated := ageDays(t, now)
		if !dated {
			return 0, 0, false, false
		}
		count++
		oldest = max(oldest, d)
		overdue = overdue || now.Sub(t.Time) > limit
	}
	return count, oldest, overdue, true
}

func apiKeyEvidence(ctx context.Context, c identity.IdentityClient, userID string, now time.Time, meta map[string]string) error {
	r, err := c.ListApiKeys(ctx, identity.ListApiKeysRequest{UserId: &userID})
	if err != nil {
		return err
	}
	if r.Items == nil || r.OpcNextPage != nil {
		return fmt.Errorf("incomplete API key list")
	}
	var created []*common.SDKTime
	for _, k := range r.Items {
		if k.LifecycleState == identity.ApiKeyLifecycleStateActive {
			created = append(created, k.TimeCreated)
		}
	}
	n, oldest, overdue, ok := credentialAges(created, now, credentialMaxAge)
	if !ok {
		return fmt.Errorf("undated API key")
	}
	meta["api_key_count"], meta["api_key_max_age_days"], meta["api_key_overdue"] = strconv.Itoa(n), strconv.Itoa(oldest), strconv.FormatBool(overdue)
	return nil
}

func secretKeyEvidence(ctx context.Context, c identity.IdentityClient, userID string, now time.Time, meta map[string]string) error {
	r, err := c.ListCustomerSecretKeys(ctx, identity.ListCustomerSecretKeysRequest{UserId: &userID})
	if err != nil {
		return err
	}
	if r.Items == nil || r.OpcNextPage != nil {
		return fmt.Errorf("incomplete customer secret key list")
	}
	var created []*common.SDKTime
	for _, k := range r.Items {
		if k.LifecycleState == identity.CustomerSecretKeySummaryLifecycleStateActive {
			created = append(created, k.TimeCreated)
		}
	}
	_, oldest, overdue, ok := credentialAges(created, now, credentialMaxAge)
	if !ok {
		return fmt.Errorf("undated customer secret key")
	}
	meta["secret_key_max_age_days"], meta["secret_key_overdue"] = strconv.Itoa(oldest), strconv.FormatBool(overdue)
	return nil
}

func authTokenEvidence(ctx context.Context, c identity.IdentityClient, userID string, now time.Time, meta map[string]string) error {
	r, err := c.ListAuthTokens(ctx, identity.ListAuthTokensRequest{UserId: &userID})
	if err != nil {
		return err
	}
	if r.Items == nil || r.OpcNextPage != nil {
		return fmt.Errorf("incomplete auth token list")
	}
	var created []*common.SDKTime
	for _, k := range r.Items {
		if k.LifecycleState == identity.AuthTokenLifecycleStateActive {
			created = append(created, k.TimeCreated)
		}
	}
	_, oldest, overdue, ok := credentialAges(created, now, credentialMaxAge)
	if !ok {
		return fmt.Errorf("undated auth token")
	}
	meta["auth_token_max_age_days"], meta["auth_token_overdue"] = strconv.Itoa(oldest), strconv.FormatBool(overdue)
	return nil
}
