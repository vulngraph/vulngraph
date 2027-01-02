package mcp

import (
	"context"
	"fmt"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// Bound per-page finding reads as well as the graph lookup. The repository
// itself is always retained; other graph matches are kept in id order.
const repoFindingAssetLimit = 100

func (h *Handler) listRepoFindings(ctx context.Context, findings FindingLister, args map[string]any, f finding.Filter) ([]finding.Finding, *bool, error) {
	scope, err := parseContextScope(ctx, map[string]any{"repo": args["repo"]}, true)
	if err != nil {
		return nil, nil, err
	}
	if _, present := args["resource_id"]; present {
		return nil, nil, fmt.Errorf("%w: pass repo or resource_id, not both", errInvalidParams)
	}
	if h.cypher == nil {
		return nil, nil, fmt.Errorf("repository lineage unavailable")
	}
	lit, err := cypherLiteral(scope.Repo)
	if err != nil {
		return nil, nil, err
	}
	complete := true
	query := func(pattern, returned string) ([]string, error) {
		q := "MATCH " + pattern + " WHERE r.name = " + lit + " OR r.id = " + lit + " RETURN " + returned + " ORDER BY " + returned + ".id LIMIT 100"
		result, err := h.cypher.RunCypher(ctx, q, 100, 100)
		if err != nil {
			return nil, fmt.Errorf("repository lineage query: %w", err)
		}
		if result.Truncated || result.ResultRows == nil || *result.ResultRows >= 100 {
			complete = false
		}
		ids := make([]string, 0, len(result.Nodes))
		for _, n := range result.Nodes {
			if n.ID != "" {
				ids = append(ids, n.ID)
			}
		}
		return ids, nil
	}
	repos, err := query("(r:Repo)", "r")
	if err != nil {
		return nil, nil, err
	}
	if len(repos) == 0 {
		return nil, nil, fmt.Errorf("%w: repository was not found in the graph", errInvalidParams)
	}
	ids := make(map[string]bool, len(repos))
	for _, id := range repos {
		ids[id] = true
	}
	for _, pattern := range []string{
		"(r:Repo)-[:DeploysTo]->(a:K8sWorkload)",
		"(r:Repo)-[:DeploysToService]->(a:Asset)",
		"(a:Asset)-[:DefinedInAsset]->(r:Repo)",
		"(a:K8sWorkload)-[:DefinedInK8sWorkload]->(r:Repo)",
		"(a:IamRole)-[:DefinedInIamRole]->(r:Repo)",
	} {
		matched, err := query(pattern, "a")
		if err != nil {
			return nil, nil, err
		}
		for _, id := range matched {
			ids[id] = true
		}
	}
	others := make([]string, 0, len(ids))
	for id := range ids {
		others = append(others, id)
	}
	sort.Strings(others)
	if len(others) > repoFindingAssetLimit {
		// Retain all matched repo nodes before filling the remaining budget.
		complete = false
		sort.Strings(repos)
		kept := make([]string, 0, repoFindingAssetLimit)
		seen := map[string]bool{}
		for _, id := range append(repos, others...) {
			if !seen[id] && len(kept) < repoFindingAssetLimit {
				kept = append(kept, id)
				seen[id] = true
			}
		}
		others = kept
	}
	f.ResourceIDs = others
	rows, err := findings.List(ctx, f)
	if err != nil {
		return nil, nil, fmt.Errorf("repository findings: %w", err)
	}
	return rows, &complete, nil
}
