package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// maxPATPages bounds the fine-grained token list per organization at 1,000.
	maxPATPages = 10
	// patRepoReads bounds how many subset tokens per organization have their
	// repository list read; the rest leave their scope unknown.
	patRepoReads = 100
	// maxPATRepoPages bounds one token's repository list at 300 repositories.
	maxPATRepoPages = 3
	// patRepoConcurrency bounds parallel per-token repository reads.
	patRepoConcurrency = 4
	// patStaleAfter is how long a token may go unused.
	patStaleAfter = 90 * 24 * time.Hour
)

// patPermissions is the permission object of a fine-grained token, one map per
// scope. A nil pointer means the listing did not return it.
type patPermissions struct {
	Organization map[string]string `json:"organization"`
	Repository   map[string]string `json:"repository"`
	Other        map[string]string `json:"other"`
}

// patGrant is one fine-grained personal access token as the organization lists
// it. The expiry and last-use fields are raw so an explicit null (no expiry,
// never used) is told apart from a field the listing did not return.
type patGrant struct {
	ID                  int64           `json:"id"`
	Owner               appAccount      `json:"owner"`
	RepositorySelection string          `json:"repository_selection"`
	Permissions         *patPermissions `json:"permissions"`
	AccessGrantedAt     string          `json:"access_granted_at"`
	TokenID             int64           `json:"token_id"`
	TokenName           string          `json:"token_name"`
	TokenExpired        *bool           `json:"token_expired"`
	TokenExpiresAt      json.RawMessage `json:"token_expires_at"`
	TokenLastUsedAt     json.RawMessage `json:"token_last_used_at"`
}

// rawTime reads an optional timestamp: absent says nothing is known, null means
// the event never happened, a string is the time. ok is false for an absent or
// unparseable value.
func rawTime(raw json.RawMessage) (t time.Time, isNull, ok bool) {
	if len(raw) == 0 {
		return time.Time{}, false, false
	}
	if string(raw) == "null" {
		return time.Time{}, true, true
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return time.Time{}, false, false
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, false, err == nil
}

// flatPermissions flattens the scoped permission object into
// "scope:name" -> level.
func flatPermissions(p patPermissions) map[string]string {
	out := map[string]string{}
	for scope, m := range map[string]map[string]string{"organization": p.Organization, "repository": p.Repository, "other": p.Other} {
		for name, level := range m {
			out[scope+":"+name] = level
		}
	}
	return out
}

// patHighRiskWrite reports write or admin on a permission that can change code,
// settings, workflows, secrets, webhooks, runners or membership. Organization
// names are matched with and without the organization_ prefix the installation
// permission list uses.
func patHighRiskWrite(p patPermissions) bool {
	for name, level := range p.Repository {
		if (level == "write" || level == "admin") && slices.Contains(highRiskPermissions, name) {
			return true
		}
	}
	for name, level := range p.Organization {
		if (level == "write" || level == "admin") && (name == "members" || slices.Contains(highRiskPermissions, "organization_"+strings.TrimPrefix(name, "organization_"))) {
			return true
		}
	}
	return false
}

// patPosture judges one token. Each key is written only when the listing
// settled the question. An expired token cannot authenticate: it has no gap on
// any key, whatever else was or was not returned. Without token_expired the
// token's standing is unknown and no key is written.
func patPosture(g patGrant, now time.Time) map[string]string {
	if g.TokenExpired == nil {
		return map[string]string{}
	}
	if *g.TokenExpired {
		return map[string]string{"no_expiry": "false", "all_repos": "false", "admin_scope": "false", "stale": "false"}
	}
	m := map[string]string{}
	if _, isNull, ok := rawTime(g.TokenExpiresAt); ok {
		m["no_expiry"] = boolString(isNull)
	}
	switch g.RepositorySelection {
	case "all":
		m["all_repos"] = "true"
	case "subset", "none":
		m["all_repos"] = "false"
	}
	if v, ok := patAdminScope(g.Permissions); ok {
		m["admin_scope"] = v
	}
	if stale, ok := patStale(g, now); ok {
		m["stale"] = boolString(stale)
	}
	return m
}

// patAdminScope proves a gap from any scope that holds a high-risk write, and
// proves its absence only when both the organization and repository scopes
// were returned: a missing scope could hold the write.
func patAdminScope(p *patPermissions) (string, bool) {
	if p == nil {
		return "", false
	}
	if patHighRiskWrite(*p) {
		return "true", true
	}
	if p.Repository != nil && p.Organization != nil {
		return "false", true
	}
	return "", false
}

// patStale says whether a token has gone unused for patStaleAfter. A token never
// used counts from when its access was approved.
func patStale(g patGrant, now time.Time) (stale, ok bool) {
	used, never, known := rawTime(g.TokenLastUsedAt)
	if !known {
		return false, false
	}
	since := used
	if never {
		granted, err := time.Parse(time.RFC3339, g.AccessGrantedAt)
		if err != nil {
			return false, false
		}
		since = granted
	}
	return now.Sub(since) > patStaleAfter, true
}

func patAssetID(baseURL, org string, id int64) string {
	return visibilityID(baseURL, "pat", org+":"+strconv.FormatInt(id, 10))
}

// listPATs pages an organization's fine-grained tokens. It reports complete
// only when the last page was short and every row was well formed and unique.
func (c *Collector) listPATs(ctx context.Context, baseURL, token, org string) ([]patGrant, bool) {
	var all []patGrant
	seen := map[int64]bool{}
	for page := 1; page <= maxPATPages; page++ {
		var rows []patGrant
		endpoint := fmt.Sprintf("/orgs/%s/personal-access-tokens?per_page=%d&page=%d", url.PathEscape(org), perPage, page)
		if c.appGET(ctx, baseURL, token, endpoint, &rows) != nil || rows == nil {
			return all, false
		}
		for _, g := range rows {
			valid := g.ID > 0 && g.Owner.Login != "" && slices.Contains([]string{"all", "subset", "none"}, g.RepositorySelection)
			if !valid || seen[g.ID] {
				return all, false
			}
			seen[g.ID] = true
			all = append(all, g)
		}
		if len(rows) < perPage {
			return all, true
		}
	}
	return all, false
}

// patScope is the repositories a subset token reaches, as far as they were read.
type patScope struct {
	Repos    []string
	Complete bool
	Read     bool
}

// readPATScopes reads the repository list of each subset token, up to
// patRepoReads per call, a few at a time. A token left unread has Read false.
func (c *Collector) readPATScopes(ctx context.Context, baseURL, token, org string, grants []patGrant, known map[string]bool) map[int64]patScope {
	out := map[int64]patScope{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, patRepoConcurrency)
	reads := 0
	for _, g := range grants {
		if g.RepositorySelection != "subset" || reads >= patRepoReads {
			continue
		}
		reads++
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return out
		}
		wg.Add(1)
		go func(g patGrant) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					log.FromContext(ctx).Error().Interface("panic", rec).Msg("personal access token scope read failed")
				}
			}()
			scope := c.readPATScope(ctx, baseURL, token, org, g.ID, known)
			mu.Lock()
			out[g.ID] = scope
			mu.Unlock()
		}(g)
	}
	wg.Wait()
	return out
}

func (c *Collector) readPATScope(ctx context.Context, baseURL, token, org string, id int64, known map[string]bool) patScope {
	var scope patScope
	for page := 1; page <= maxPATRepoPages; page++ {
		var rows []struct {
			FullName string `json:"full_name"`
		}
		endpoint := fmt.Sprintf("/orgs/%s/personal-access-tokens/%d/repositories?per_page=%d&page=%d", url.PathEscape(org), id, perPage, page)
		if c.appGET(ctx, baseURL, token, endpoint, &rows) != nil || rows == nil {
			return patScope{}
		}
		for _, r := range rows {
			if known[r.FullName] {
				scope.Repos = append(scope.Repos, r.FullName)
			}
		}
		if len(rows) < perPage {
			scope.Read, scope.Complete = true, true
			return scope
		}
	}
	scope.Read = true
	return scope
}

// patAssets projects one organization's tokens into assets and their edges to
// the repositories they reach.
func patAssets(baseURL, org string, grants []patGrant, scopes map[int64]patScope, now time.Time) ([]asset.Asset, []asset.Edge) {
	var assets []asset.Asset
	var edges []asset.Edge
	for _, g := range grants {
		id := patAssetID(baseURL, org, g.ID)
		meta := map[string]string{
			"organization":         org,
			"pat_id":               strconv.FormatInt(g.ID, 10),
			"owner":                g.Owner.Login,
			"repository_selection": g.RepositorySelection,
			"token_name":           textOrUnknown(g.TokenName),
			"access_granted_at":    textOrUnknown(g.AccessGrantedAt),
		}
		if g.TokenID > 0 {
			meta["token_id"] = strconv.FormatInt(g.TokenID, 10)
		}
		if g.TokenExpired != nil {
			meta["token_expired"] = strconv.FormatBool(*g.TokenExpired)
		}
		if g.Permissions != nil {
			meta["permissions"] = jsonString(flatPermissions(*g.Permissions))
		}
		for key, raw := range map[string]json.RawMessage{"token_expires_at": g.TokenExpiresAt, "token_last_used_at": g.TokenLastUsedAt} {
			if t, isNull, ok := rawTime(raw); ok && !isNull {
				meta[key] = t.UTC().Format(time.RFC3339)
			}
		}
		scope, scoped := scopes[g.ID]
		if scoped && scope.Read {
			meta["repositories_coverage"] = "partial"
			if scope.Complete {
				meta["repositories_coverage"] = "complete"
			}
		}
		for k, v := range patPosture(g, now) {
			meta[k] = v
		}
		assets = append(assets, visibilityAsset(id, "github_pat", textOrUnknown(g.TokenName)+" ("+g.Owner.Login+")", meta, now))
		if scoped && scope.Read && g.TokenExpired != nil && !*g.TokenExpired {
			repos := slices.Clone(scope.Repos)
			sort.Strings(repos)
			for _, r := range uniqueStrings(repos) {
				coverage := "observed_intersection"
				if scope.Complete {
					coverage = "complete"
				}
				edges = append(edges, visibilityEdge(id, "github_pat", r, "github_repo", "github_grant_repository", "observed_grant", coverage))
			}
		}
	}
	return assets, edges
}

// orgPosture is what the org-level reads produced for the installation.
type orgPosture struct {
	Assets []asset.Asset
	Edges  []asset.Edge
	// PATsComplete is true when the token list of every organization was read to
	// its end, so a token missing from this sweep is gone.
	PATsComplete bool
}

// collectOrgPosture reads the optional organization-level settings, secrets and
// fine-grained token inventory for every organization that owns a listed
// repository. A read the token has no permission for is not made, so its keys
// are absent and the org asset names the permission as missing.
func (c *Collector) collectOrgPosture(ctx context.Context, baseURL, token string, permissions map[string]string, repos []repo, now time.Time) orgPosture {
	out := orgPosture{PATsComplete: canReadOrg(permissions, permOrgPATs)}
	known := make(map[string]bool, len(repos))
	for _, r := range repos {
		known[r.FullName] = true
	}
	for _, org := range organizations(repos) {
		reads := c.readOrg(ctx, baseURL, token, org, permissions)
		if canReadOrg(permissions, permOrgPATs) {
			grants, complete := c.listPATs(ctx, baseURL, token, org)
			if !complete {
				reads.Unread = append(reads.Unread, "personal_access_tokens")
				out.PATsComplete = false
			}
			assets, edges := patAssets(baseURL, org, grants, c.readPATScopes(ctx, baseURL, token, org, grants, known), now)
			out.Assets = append(out.Assets, assets...)
			out.Edges = append(out.Edges, edges...)
		} else {
			reads.Missing = append(reads.Missing, permOrgPATs)
		}
		sort.Strings(reads.Missing)
		out.Assets = append(out.Assets, orgAsset(baseURL, org, orgMetadata(reads, now), now))
	}
	return out
}

// orgScopeCount is how many assets of type typ the sweep wrote.
func orgScopeCount(assets []asset.Asset, typ string) int {
	n := 0
	for _, a := range assets {
		if a.Type == typ {
			n++
		}
	}
	return n
}
