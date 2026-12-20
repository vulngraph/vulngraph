package github

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The optional organization permissions the org reads need, as the installation
// token reports them. Each read is made only when its permission is reported.
const (
	permOrgAdministration = "organization_administration"
	permOrgSecrets        = "organization_secrets"
	permOrgPATs           = "organization_personal_access_tokens"
)

const (
	// maxOrgSecretPages is GitHub's own ceiling: an organization holds at most
	// 1,000 Actions secrets, which is ten pages of 100.
	maxOrgSecretPages = 10
	// secretStaleAfter is how long an Actions secret may go unrotated.
	secretStaleAfter = 365 * 24 * time.Hour
	// maxSecretNames bounds the secret names written into asset metadata.
	maxSecretNames = 50
)

// canReadOrg reports whether the token's permissions include the named
// organization permission at read or write. Any other level is not accepted
// and leaves what it gates unread, like canReadBranchRules.
func canReadOrg(permissions map[string]string, name string) bool {
	level := permissions[name]
	return level == "read" || level == "write"
}

// organizations returns the distinct organizations that own a listed
// repository, sorted. An installation covers one account, so this is one org
// in practice.
func organizations(repos []repo) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range repos {
		if r.Owner.Type == "Organization" && r.Owner.Login != "" && !seen[r.Owner.Login] {
			seen[r.Owner.Login] = true
			out = append(out, r.Owner.Login)
		}
	}
	sort.Strings(out)
	return out
}

func orgAssetID(baseURL, login string) string { return visibilityID(baseURL, "org", login) }

// The org read bodies. A pointer is nil when the field was absent or null, which
// is how GitHub reports a field the caller may not see (for example
// two_factor_requirement_enabled, which only an owner receives).
type orgSettingsBody struct {
	Login                 string  `json:"login"`
	TwoFactorRequired     *bool   `json:"two_factor_requirement_enabled"`
	DefaultRepoPermission *string `json:"default_repository_permission"`
	CreatePublicRepos     *bool   `json:"members_can_create_public_repositories"`
	ForkPrivateRepos      *bool   `json:"members_can_fork_private_repositories"`
}

type orgActionsBody struct {
	EnabledRepositories *string `json:"enabled_repositories"`
	AllowedActions      *string `json:"allowed_actions"`
	ShaPinningRequired  *bool   `json:"sha_pinning_required"`
}

type orgWorkflowBody struct {
	DefaultWorkflowPermissions *string `json:"default_workflow_permissions"`
	CanApprovePRs              *bool   `json:"can_approve_pull_request_reviews"`
}

type orgSecret struct {
	Name       string `json:"name"`
	UpdatedAt  string `json:"updated_at"`
	Visibility string `json:"visibility"`
}

// orgSecretPage is one page of the org Actions secrets list. The values are
// never returned by this endpoint and never read.
type orgSecretPage struct {
	TotalCount *int         `json:"total_count"`
	Secrets    *[]orgSecret `json:"secrets"`
}

// orgReads is what one organization's reads settled. A nil field was not read
// (permission not reported, failed, forbidden or partial) and writes no key.
type orgReads struct {
	Settings *orgSettingsBody
	Actions  *orgActionsBody
	Workflow *orgWorkflowBody
	Secrets  []orgSecret
	// SecretsRead is true only when every page was read and agreed with total_count.
	SecretsRead bool
	Missing     []string
	Unread      []string
}

func enumValue(v *string, allowed ...string) (string, bool) {
	if v == nil || !slices.Contains(allowed, *v) {
		return "", false
	}
	return *v, true
}

func putBool(m map[string]string, key string, v *bool) {
	if v != nil {
		m[key] = strconv.FormatBool(*v)
	}
}

// orgMetadata turns what the reads settled into the org asset's metadata. A key
// is written only for a field GitHub returned with a known value, so a check
// reads absence as unknown and never as a disabled setting.
func orgMetadata(r orgReads, now time.Time) map[string]string {
	m := map[string]string{
		"missing_permissions": jsonString(nonNil(r.Missing)),
		"unread":              jsonString(nonNil(r.Unread)),
	}
	if s := r.Settings; s != nil {
		putBool(m, "two_factor_required", s.TwoFactorRequired)
		if v, ok := enumValue(s.DefaultRepoPermission, "read", "write", "admin", "none"); ok {
			m["default_repo_permission"] = v
		}
		putBool(m, "members_can_create_public_repos", s.CreatePublicRepos)
		putBool(m, "members_can_fork_private_repos", s.ForkPrivateRepos)
	}
	if a := r.Actions; a != nil {
		enabled, enabledKnown := enumValue(a.EnabledRepositories, "all", "none", "selected")
		if enabledKnown {
			m["actions_enabled_repositories"] = enabled
		}
		// With Actions disabled for every repository no policy applies, and
		// without knowing whether it is, the policy is not judged.
		if v, ok := enumValue(a.AllowedActions, "all", "local_only", "selected"); ok && enabledKnown && enabled != "none" {
			m["allowed_actions"] = v
		}
		putBool(m, "sha_pinning_required", a.ShaPinningRequired)
	}
	if w := r.Workflow; w != nil {
		if v, ok := enumValue(w.DefaultWorkflowPermissions, "read", "write"); ok {
			m["default_workflow_permissions"] = v
		}
		putBool(m, "can_approve_prs", w.CanApprovePRs)
	}
	if r.SecretsRead {
		secretMetadata(m, r.Secrets, now)
	}
	return m
}

// secretMetadata judges the org Actions secrets, names and timestamps only. A
// secret whose visibility or timestamp is not understood leaves the matching
// verdict out, because it could hold the gap.
func secretMetadata(m map[string]string, secrets []orgSecret, now time.Time) {
	m["secrets_count"] = strconv.Itoa(len(secrets))
	var broad, stale []string
	var oldest time.Time
	visibilityKnown, timesKnown := true, true
	for _, s := range secrets {
		switch s.Visibility {
		case "all":
			broad = append(broad, s.Name)
		case "private", "selected":
		default:
			visibilityKnown = false
		}
		updated, err := time.Parse(time.RFC3339, s.UpdatedAt)
		if err != nil {
			timesKnown = false
			continue
		}
		if oldest.IsZero() || updated.Before(oldest) {
			oldest = updated
		}
		if now.Sub(updated) > secretStaleAfter {
			stale = append(stale, s.Name)
		}
	}
	if len(broad) > 0 || visibilityKnown {
		m["secrets_broad_visibility"] = strconv.FormatBool(len(broad) > 0)
		m["secrets_broad_visibility_names"] = jsonString(cappedNames(broad))
	}
	if len(stale) > 0 || timesKnown {
		m["secrets_stale"] = strconv.FormatBool(len(stale) > 0)
		m["secrets_stale_names"] = jsonString(cappedNames(stale))
	}
	if !oldest.IsZero() {
		m["oldest_secret_updated_at"] = oldest.UTC().Format(time.RFC3339)
	}
}

func cappedNames(names []string) []string {
	out := slices.Clone(names)
	sort.Strings(out)
	if len(out) > maxSecretNames {
		out = out[:maxSecretNames]
	}
	return nonNil(out)
}

// readOrg makes the org settings, Actions policy and secrets reads the token's
// permissions allow. A failed, forbidden or partial read is named in Unread and
// writes nothing; a permission the token does not report is named in Missing and
// is not asked for.
func (c *Collector) readOrg(ctx context.Context, baseURL, token, org string, permissions map[string]string) orgReads {
	var out orgReads
	base := "/orgs/" + url.PathEscape(org)
	if canReadOrg(permissions, permOrgAdministration) {
		var s orgSettingsBody
		if c.appGET(ctx, baseURL, token, base, &s) == nil && (s.Login == "" || strings.EqualFold(s.Login, org)) {
			out.Settings = &s
		} else {
			out.Unread = append(out.Unread, "settings")
		}
		var a orgActionsBody
		if c.appGET(ctx, baseURL, token, base+"/actions/permissions", &a) == nil {
			out.Actions = &a
		} else {
			out.Unread = append(out.Unread, "actions_permissions")
		}
		var w orgWorkflowBody
		if c.appGET(ctx, baseURL, token, base+"/actions/permissions/workflow", &w) == nil {
			out.Workflow = &w
		} else {
			out.Unread = append(out.Unread, "workflow_permissions")
		}
	} else {
		out.Missing = append(out.Missing, permOrgAdministration)
	}
	if canReadOrg(permissions, permOrgSecrets) {
		out.Secrets, out.SecretsRead = c.listOrgSecrets(ctx, baseURL, token, base)
		if !out.SecretsRead {
			out.Unread = append(out.Unread, "secrets")
		}
	} else {
		out.Missing = append(out.Missing, permOrgSecrets)
	}
	return out
}

// listOrgSecrets pages the org Actions secrets. It reports complete only when
// the last page was short and the count matched the reported total.
func (c *Collector) listOrgSecrets(ctx context.Context, baseURL, token, base string) ([]orgSecret, bool) {
	var all []orgSecret
	seen := map[string]bool{}
	expected := -1
	for page := 1; page <= maxOrgSecretPages; page++ {
		var body orgSecretPage
		if c.appGET(ctx, baseURL, token, fmt.Sprintf("%s/actions/secrets?per_page=%d&page=%d", base, perPage, page), &body) != nil || body.Secrets == nil {
			return nil, false
		}
		if body.TotalCount != nil {
			if *body.TotalCount < 0 || (expected >= 0 && expected != *body.TotalCount) {
				return nil, false
			}
			expected = *body.TotalCount
		}
		for _, s := range *body.Secrets {
			if s.Name == "" || seen[s.Name] {
				return nil, false
			}
			seen[s.Name] = true
			all = append(all, s)
		}
		if len(*body.Secrets) < perPage {
			return all, expected < 0 || expected == len(all)
		}
	}
	return nil, false
}

func orgAsset(baseURL, org string, meta map[string]string, now time.Time) asset.Asset {
	return visibilityAsset(orgAssetID(baseURL, org), "github_org", org, meta, now)
}
