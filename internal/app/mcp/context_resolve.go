package mcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// cypherLiteral is the only way a selector may enter a Cypher query. Invalid
// UTF-8 and control characters are refused rather than silently changed.
func cypherLiteral(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("%w: invalid UTF-8 in graph selector", errInvalidParams)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: control character in graph selector", errInvalidParams)
		}
	}
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return "'" + s + "'", nil
}

type resolvedScope struct {
	Assets     []asset.Asset
	ResolvedBy []string
	Truncated  bool
	Known      bool
	Warnings   []string
}

// resolveContextScope intersects all selectors before returning a bounded set.
// A capped inventory or graph read is explicitly a lower bound. No inaccessible
// row or out-of-scope id is returned or counted.
func (h *Handler) resolveContextScope(ctx context.Context, s contextScope, maxAssets int) (resolvedScope, error) {
	out := resolvedScope{Assets: []asset.Asset{}, Known: true}
	if h.assets == nil {
		out.Known = false
		out.Warnings = append(out.Warnings, "asset inventory unavailable")
		return out, nil
	}
	if scopeAccounts(ctx) != nil && (s.Repo != "" || s.Service != "" || s.Owner != "") {
		return out, fmt.Errorf("%w: repo, service and owner selectors are unavailable to account-limited credentials", errInvalidParams)
	}
	if s.AccountID != "" && !inScope(ctx, s.AccountID) {
		return out, errOutOfScope("account", s.AccountID)
	}
	var repoIDs map[string]bool
	if s.Repo != "" {
		if h.cypher == nil {
			out.Known = false
			out.Warnings = append(out.Warnings, "repository lineage unavailable")
			return out, nil
		}
		lit, err := cypherLiteral(s.Repo)
		if err != nil {
			return out, err
		}
		repoIDs = map[string]bool{}
		// Each relationship has a typed endpoint and a direction; using one
		// query per table avoids treating declarations as reverse deployments.
		patterns := []string{
			"(r:Repo)-[:DeploysTo]->(a:K8sWorkload)",
			"(r:Repo)-[:DeploysToService]->(a:Asset)",
			"(a:Asset)-[:DefinedInAsset]->(r:Repo)",
			"(a:K8sWorkload)-[:DefinedInK8sWorkload]->(r:Repo)",
			"(a:IamRole)-[:DefinedInIamRole]->(r:Repo)",
			"(r:Repo)-[:FederatedAccess]->(a:IamRole)",
			"(a:IamRole)-[:KeyExposedIn]->(r:Repo)",
		}
		for _, pattern := range patterns {
			q := "MATCH " + pattern + " WHERE r.name = " + lit + " OR r.id = " + lit + " RETURN a LIMIT 100"
			r, err := h.cypher.RunCypher(ctx, q, 100, 100)
			if err != nil {
				out.Known = false
				out.Warnings = append(out.Warnings, "repository lineage query failed")
				return out, nil
			}
			if r.Truncated || r.ResultRows == nil || *r.ResultRows >= 100 {
				out.Truncated = true
			}
			for _, n := range r.Nodes {
				if n.ID != "" && inScope(ctx, n.AccountID) {
					repoIDs[n.ID] = true
				}
			}
		}
		out.ResolvedBy = append(out.ResolvedBy, "repo_graph_lineage")
	}
	var candidates []asset.Asset
	if len(s.AssetIDs) > 0 {
		out.ResolvedBy = append(out.ResolvedBy, "asset_ids")
		for _, id := range s.AssetIDs {
			a, err := h.assets.GetInventory(ctx, id)
			if errors.Is(err, asset.ErrNotFound) {
				continue
			}
			if err != nil {
				return out, err
			}
			if inScope(ctx, a.AccountID) {
				candidates = append(candidates, a)
			}
		}
	} else if repoIDs != nil {
		for id := range repoIDs {
			a, err := h.assets.GetInventory(ctx, id)
			if errors.Is(err, asset.ErrNotFound) {
				out.Truncated = true
				continue
			}
			if err != nil {
				return out, err
			}
			if inScope(ctx, a.AccountID) {
				candidates = append(candidates, a)
			}
		}
		slices.SortFunc(candidates, func(a, b asset.Asset) int { return strings.Compare(a.ID, b.ID) })
	} else {
		// List's maximum page size is 100. The post-read environment and
		// service filters may leave fewer than requested; report a lower bound
		// whenever the candidate page filled.
		f := asset.Filter{AccountID: s.AccountID, AccountIn: scopeAccounts(ctx), Limit: 100}
		if s.Tag != "" {
			k, v, ok := strings.Cut(s.Tag, "=")
			if !ok || k == "" || v == "" {
				return out, fmt.Errorf("%w: tag must be key=value", errInvalidParams)
			}
		}
		var err error
		candidates, err = h.assets.List(ctx, f)
		if err != nil {
			return out, err
		}
		if len(candidates) >= 100 {
			out.Truncated = true
		}
	}
	if s.AccountID != "" {
		out.ResolvedBy = append(out.ResolvedBy, "account_filter")
	}
	if s.Environment != "" {
		out.ResolvedBy = append(out.ResolvedBy, "environment_filter")
	}
	if s.Tag != "" {
		out.ResolvedBy = append(out.ResolvedBy, "tag_filter")
	}
	if s.Owner != "" {
		out.ResolvedBy = append(out.ResolvedBy, "owner_filter")
	}
	if s.Owner != "" && h.assetDetails == nil {
		out.Known = false
		out.Warnings = append(out.Warnings, "owner resolution unavailable")
		return out, nil
	}
	matchKeys := []string{asset.NormalizeOwner(s.Owner)}
	if s.Owner != "" && h.ownerSettings == nil {
		out.Known = false
		out.Warnings = append(out.Warnings, "owner aliases unavailable")
	}
	if s.Owner != "" && h.ownerSettings != nil {
		st, err := h.ownerSettings.Get(ctx)
		if err != nil {
			out.Known = false
			out.Warnings = append(out.Warnings, "owner aliases unavailable")
			return out, nil
		}
		matchKeys = st.Config().Aliases.MatchKeys(s.Owner)
	}
	seen := map[string]bool{}
	for _, a := range candidates {
		if seen[a.ID] || !inScope(ctx, a.AccountID) || (s.AccountID != "" && a.AccountID != s.AccountID) || (repoIDs != nil && !repoIDs[a.ID]) {
			continue
		}
		if s.Environment != "" && string(asset.ClassifyEnvironment(a).Env) != s.Environment {
			continue
		}
		if s.Tag != "" {
			if asset.TagsUnknown(a) {
				out.Known = false
				if !slices.Contains(out.Warnings, "some asset tags were not read") {
					out.Warnings = append(out.Warnings, "some asset tags were not read")
				}
				continue
			}
			k, v, _ := strings.Cut(s.Tag, "=")
			if a.Tags[k] != v {
				continue
			}
		}
		if s.Owner != "" {
			o, err := h.assetDetails.ResolveOwner(ctx, a, h.ownerTags)
			if err != nil || !o.Resolved() {
				out.Known = false
				if !slices.Contains(out.Warnings, "some owners were not resolved") {
					out.Warnings = append(out.Warnings, "some owners were not resolved")
				}
				continue
			}
			if !slices.Contains(matchKeys, asset.NormalizeOwner(o.Team)) {
				continue
			}
		}
		if s.Service != "" {
			matched := false
			if asset.TagsUnknown(a) {
				out.Known = false
				if !slices.Contains(out.Warnings, "some asset tags were not read") {
					out.Warnings = append(out.Warnings, "some asset tags were not read")
				}
			}
			for k, v := range a.Tags {
				if (strings.EqualFold(k, "service") || strings.EqualFold(k, "app")) && strings.EqualFold(v, s.Service) {
					matched = true
					if !slices.Contains(out.ResolvedBy, "service_tag_match") {
						out.ResolvedBy = append(out.ResolvedBy, "service_tag_match")
					}
				}
			}
			name := strings.ToLower(a.Name)
			service := strings.ToLower(s.Service)
			if name == service || strings.HasSuffix(name, "/"+service) {
				matched = true
				if !slices.Contains(out.ResolvedBy, "service_name_match") {
					out.ResolvedBy = append(out.ResolvedBy, "service_name_match")
				}
			}
			if s.Repo != "" && strings.HasSuffix(strings.ToLower(s.Repo), "/"+service) {
				matched = true
				if !slices.Contains(out.ResolvedBy, "service_repo_match") {
					out.ResolvedBy = append(out.ResolvedBy, "service_repo_match")
				}
			}
			if !matched {
				continue
			}
		}
		seen[a.ID] = true
		out.Assets = append(out.Assets, a)
	}
	if maxAssets < 0 {
		maxAssets = 0
	}
	if len(out.Assets) > maxAssets {
		out.Assets = out.Assets[:maxAssets]
		out.Truncated = true
	}
	return out, nil
}
