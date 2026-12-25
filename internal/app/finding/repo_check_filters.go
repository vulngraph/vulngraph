package finding

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// checkCategories is the one definition of each Findings "type": a predicate
// on a check id (%[1]s). The web UI sends the name and labels it; it holds no
// copy of the rule. check_id is part of a finding's deterministic id, so these
// can run before the argMax collapse.
var checkCategories = map[string]string{
	"privesc":       "(positionCaseInsensitive(%[1]s, 'privesc') > 0 OR (positionCaseInsensitive(%[1]s, 'cluster-admin') > 0 AND positionCaseInsensitive(%[1]s, 'k8s-') = 0))",
	"k8s":           "startsWith(lower(%[1]s), 'k8s-')",
	"exposure":      "multiSearchAnyCaseInsensitive(%[1]s, ['public', 'internet', 'exposed', 'world-open', 'facing', 'eip'])",
	"dns":           "multiSearchAnyCaseInsensitive(%[1]s, ['dns', 'cname', 'takeover'])",
	"cert":          "positionCaseInsensitive(%[1]s, 'cert') > 0",
	"vulnerability": "(startsWith(lower(%[1]s), 'cve-') OR startsWith(lower(%[1]s), 'ghsa-') OR positionCaseInsensitive(%[1]s, 'osv') > 0)",
	"network":       "multiSearchAnyCaseInsensitive(%[1]s, ['security-group', 'firewall', 'node-port', 'sg-'])",
	"audit":         "multiSearchAnyCaseInsensitive(%[1]s, ['cloudtrail', 'logging', 'audit'])",
}

// findingProvider says which provider a finding belongs to. Findings carry
// no provider column, so the provider is read from what does carry one:
//
//   - sources names the sources that are about one provider's estate only.
//     Their findings belong to it whether or not the resource joined the
//     inventory (a GuardDuty finding on a role with an IAM path never does).
//   - Every other source (cspm, supply_chain, iac, image scans) spans
//     providers, so its finding belongs to the provider of the asset it is
//     on: a GitHub repository's CVE is GitHub, an ECR image's is AWS. A
//     package asset has no provider of its own; it belongs to the provider
//     of every image, host or repository that ships it (a fresh
//     runs_package or depends_on edge), so a package in an ECR image and in
//     a GitHub repository is under both.
//   - checkPrefixes decide only for such a finding whose resource resolves
//     to no provider at all. A CVE check id names no provider.
//
// A finding none of them resolves is under ProviderUnknown, never dropped
// from every provider without a trace.
type findingProvider struct {
	sources       []string
	checkPrefixes []string
}

// ProviderUnknown selects the findings no provider rule resolves: a
// multi-provider source's finding whose resource has no provider in the
// inventory or its package lineage, and whose check id names none.
const ProviderUnknown = "unknown"

// ValidProvider reports whether name is a value the provider filter takes.
func ValidProvider(name string) bool {
	_, ok := findingProviders[name]
	return ok || name == ProviderUnknown
}

// ProviderNames lists the values the provider filter takes.
func ProviderNames() []string {
	return append(slices.Sorted(maps.Keys(findingProviders)), ProviderUnknown)
}

// allCheckPrefixes is every provider's check-id prefixes, in provider order.
func allCheckPrefixes() []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(findingProviders)) {
		out = append(out, findingProviders[name].checkPrefixes...)
	}
	return out
}

// packageLineageEdges are the fresh edges from an image, host or repository
// to a package it ships.
const packageLineageEdges = `edge_type IN ('runs_package', 'depends_on') AND ` + graphschema.EdgeFreshnessCond

// providerAssetIDs selects the ids whose provider matches cmp ("= ?" for one
// provider, a non-empty test for any): the assets with it, and the packages those
// assets ship.
func providerAssetIDs(cmp string) string {
	return "SELECT id FROM assets WHERE provider " + cmp +
		" UNION ALL SELECT dst_id FROM graph_edges WHERE " + packageLineageEdges +
		" AND src_id IN (SELECT id FROM assets WHERE provider " + cmp + ")"
}

// prefixConds matches a check id against prefixes, one argument each.
func prefixConds(checkCol string, prefixes []string) (string, []any) {
	parts := make([]string, len(prefixes))
	args := make([]any, len(prefixes))
	for i, pre := range prefixes {
		parts[i], args[i] = "startsWith("+checkCol+", ?)", pre
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

var findingProviders = map[string]findingProvider{
	"aws":        {sources: []string{"aws_guardduty"}, checkPrefixes: []string{"aws-"}},
	"azure":      {sources: []string{"azure_defender"}, checkPrefixes: []string{"azure-"}},
	"gcp":        {sources: []string{"gcp_scc"}, checkPrefixes: []string{"gcp-", "gcp_"}},
	"github":     {sources: []string{"ghas_code_scanning", "ghas_secrets", "ci_access"}, checkPrefixes: []string{"github-"}},
	"kubernetes": {checkPrefixes: []string{"k8s-"}},
}

// singleProviderSources is every source findingProviders assigns outright,
// sorted so the SQL text is stable.
func singleProviderSources() []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(findingProviders)) {
		out = append(out, findingProviders[name].sources...)
	}
	return out
}

// providerCond is the provider filter over a finding's identity columns
// (resource_id is part of a finding's id), so it runs before the argMax
// collapse. The asset side reads only id and provider, which never changes
// for an id; it is a classification, not an inventory count, so it keeps
// dead ephemeral rows (a finding on a terminated instance is still AWS).
func providerCond(name, checkCol, sourceCol, resourceCol string) (string, []any, bool) {
	singlePh, singleIn := dbutil.CHIn(singleProviderSources())
	unresolved := resourceCol + " NOT IN (" + providerAssetIDs("!= ''") + ")"
	if name == ProviderUnknown {
		prefixes, pargs := prefixConds(checkCol, allCheckPrefixes())
		args := append(append([]any{}, singleIn...), pargs...)
		return "(" + sourceCol + " NOT IN (" + singlePh + ") AND " + unresolved + " AND NOT " + prefixes + ")", args, true
	}
	p, ok := findingProviders[name]
	if !ok {
		return "", nil, false
	}
	var (
		parts []string
		args  []any
	)
	if len(p.sources) > 0 {
		ph, in := dbutil.CHIn(p.sources)
		parts = append(parts, sourceCol+" IN ("+ph+")")
		args = append(args, in...)
	}
	args = append(args, singleIn...)
	args = append(args, name, name)
	prefixes, pargs := prefixConds(checkCol, p.checkPrefixes)
	args = append(args, pargs...)
	parts = append(parts, "("+sourceCol+" NOT IN ("+singlePh+") AND ("+
		resourceCol+" IN ("+providerAssetIDs("= ?")+") OR ("+unresolved+" AND "+prefixes+")))")
	return "(" + strings.Join(parts, " OR ") + ")", args, true
}

// identityConds are the filters on a finding's identity columns (check_id,
// source, resource_id): one value per id across every version, so they are
// safe before the argMax collapse and prune the rows it aggregates. checkCol,
// sourceCol and resourceCol name the columns as the query's scope sees them.
func identityConds(f Filter, checkCol, sourceCol, resourceCol string) ([]string, []any) {
	var (
		conds []string
		args  []any
	)
	if c, ok := checkCategories[f.Category]; ok {
		conds = append(conds, fmt.Sprintf(c, checkCol))
	}
	if c, pargs, ok := providerCond(f.Provider, checkCol, sourceCol, resourceCol); ok {
		conds = append(conds, c)
		args = append(args, pargs...)
	}
	if len(f.CheckIDIn) > 0 {
		ph, in := dbutil.CHIn(f.CheckIDIn)
		conds = append(conds, checkCol+" IN ("+ph+")")
		args = append(args, in...)
	}
	return conds, args
}

// searchCond matches f.Search as a case-insensitive substring of a finding's
// title, check id or resource id. title is rewritten by re-observation, so a
// caller applies it to the latest version (after the argMax collapse); on the
// raw rows it only discovers candidates.
func searchCond(f Filter, titleCol, checkCol, resourceCol string) (string, []any) {
	if f.Search == "" {
		return "", nil
	}
	cond := "(positionCaseInsensitive(" + titleCol + ", ?) > 0 OR positionCaseInsensitive(" + checkCol +
		", ?) > 0 OR positionCaseInsensitive(" + resourceCol + ", ?) > 0)"
	return cond, []any{f.Search, f.Search, f.Search}
}
