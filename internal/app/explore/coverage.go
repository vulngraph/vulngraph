package explore

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// The graph-coverage caveat a Cypher answer carries on every surface (the
// Explore page's POST /api/graph/cypher and MCP run_cypher / graph_query): the
// load rule (graphschema.LoadRule()) leaves some inventory assets out of the
// graph, so a count or list of a type it prunes is short of the estate, and
// nothing in the result says so.

// InventoryCounter counts the inventory by asset type and says which
// managed clusters no Kubernetes connector reads inside, whose Kubernetes
// assets were never collected. asset.Service implements it.
type InventoryCounter interface {
	Summary(ctx context.Context) (asset.Summary, error)
	ClusterCoverage(ctx context.Context) (asset.ClusterCoverageReport, error)
}

// maxCoverageTypes bounds the asset types one answer's coverage check reads,
// each one graph count.
const maxCoverageTypes = 5

var (
	// assetTypeName is the shape of an asset type, safe as a Cypher literal.
	assetTypeName = regexp.MustCompile(`^[a-z0-9_]+$`)
	// worldOpenFilter is a filter to world-open security groups (public_tier
	// 1), which the load rule always keeps.
	worldOpenFilter = regexp.MustCompile(`(?i)\bpublic_tier\s*(?:(?::|=)\s*1|>=\s*1|>\s*0)\b`)
)

// QueryTypes names the asset types a query's text filters on by literal
// ({type:'x'}, a.type = 'x', a.type IN [...], a folded equality), first
// occurrence order, sentinels left out. A negated literal is no filter on it.
func QueryTypes(text string) []string {
	return slices.DeleteFunc(typeTypes(text).literals, graphschema.IsSentinelNodeType)
}

// CoverageTypes is the type filter a query's text applies (typeTypes), less
// the types the query's own filter keeps whole in the graph: the load rule
// always keeps a world-open security group, so a security group query
// filtered to public_tier 1 reads every one.
func CoverageTypes(text string) TypeFilter {
	a := typeTypes(text)
	f := TypeFilter{Types: slices.DeleteFunc(a.literals, graphschema.IsSentinelNodeType), Patterns: a.patterns, Opaque: a.opaque}
	f.labels = matchedNodeLabels(text)
	queryable := graphschema.QueryableNodeLabels()
	for _, name := range f.labels {
		label, ok := graphschema.NodeLabelByName(name)
		if !ok || !slices.Contains(queryable, name) || slices.ContainsFunc(label.Props, func(p graphschema.Prop) bool { return p.Name == "type" }) {
			continue
		}
		for _, typ := range label.AssetTypes {
			if !graphschema.IsSentinelNodeType(typ) && !slices.Contains(f.Types, typ) {
				f.Types = append(f.Types, typ)
			}
		}
	}
	if worldOpenFilter.MatchString(text) {
		f.whole = []string{"security_group"}
		f.Types = slices.DeleteFunc(f.Types, func(t string) bool { return slices.Contains(f.whole, t) })
	}
	return f
}

// resolve is the filter's literal types, then every inventory type one of its
// patterns matches in name order, less the types the query keeps whole.
func (f TypeFilter) resolve(inventory map[string]int) []string {
	out := slices.Clone(f.Types)
	known := make([]string, 0, len(inventory))
	for t := range inventory {
		known = append(known, t)
	}
	slices.Sort(known)
	for _, t := range known {
		if slices.Contains(out, t) || slices.Contains(f.whole, t) || graphschema.IsSentinelNodeType(t) || !assetTypeName.MatchString(t) {
			continue
		}
		if slices.ContainsFunc(f.Patterns, func(p TypePattern) bool { return p.Matches(t) }) {
			out = append(out, t)
		}
	}
	return out
}

// PrunedCoverage warns, for each asset type an answer filters on, when the
// graph holds fewer of that type than the inventory. A pattern on the type is
// resolved against the inventory's types, and a type filter the check cannot
// read gets the load rule's caveat. countedAt names where the inventory of a
// type is counted on the caller's surface. A comparison that cannot be read
// is said to be unknown, never left out: no warning would read as "the graph
// holds every one".
func PrunedCoverage(ctx context.Context, inv InventoryCounter, runner CypherRunner, f TypeFilter, countedAt func(assetType string) string) []string {
	f.Types = slices.DeleteFunc(slices.Clone(f.Types), func(t string) bool { return !assetTypeName.MatchString(t) })
	out := kubernetesGap(ctx, inv, f)
	if f.readsOnDemand() {
		out = append(out, "package assets are not queryable through Cypher (the package inventory is served on demand), "+
			"so a Cypher answer never counts or lists them, whatever the estate holds, and this one is no count or list of packages; "+countedAt(onDemandType)+
			" counts and lists them, and a package named query or get_asset_context's package_findings reads what they carry")
	}
	if f.Empty() {
		return out
	}
	if len(f.Opaque) > 0 {
		out = append(out, fmt.Sprintf("the query references the asset type in a form the coverage check cannot read (%s): "+
			"the graph loads only some assets (%s), so a count or list here may be short of the inventory, and a 0 does not mean none in the estate",
			strings.Join(f.Opaque, "; "), graphschema.LoadRule()))
	}
	if len(f.Types) == 0 && len(f.Patterns) == 0 {
		return out
	}
	names := slices.Clone(f.Types)
	for _, p := range f.Patterns {
		names = append(names, p.String())
	}
	unknown := func(reason string) []string {
		return append(out, fmt.Sprintf("whether the graph holds every %s asset could not be checked (%s): "+
			"the graph loads only some assets (%s), so a count or list here may be short of the inventory",
			strings.Join(names, ", "), reason, graphschema.LoadRule()))
	}
	if _, scoped := estatescope.From(ctx); scoped {
		// The inventory counts span every account, so a credential limited to
		// some is told the rule, never another account's count.
		return unknown("the inventory comparison spans every account, and this credential is limited to some")
	}
	if inv == nil {
		return unknown("this server has no inventory count to compare")
	}
	sum, err := inv.Summary(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("explore: graph coverage inventory counts unavailable")
		return unknown("the inventory counts could not be read")
	}
	types := f.resolve(sum.ByType)
	for _, t := range f.substituted(types, sum.ByType) {
		out = append(out, fmt.Sprintf("the question names %s, but the query filters on %s instead: its answer is not a count or list of %s",
			t, strings.Join(names, ", "), t))
	}
	if len(types) > maxCoverageTypes {
		out = append(out, fmt.Sprintf("the query reads %d asset types and only %d were checked against the inventory (not %s): "+
			"the graph loads only some assets (%s), so a count or list of them here may be short of the inventory",
			len(types), maxCoverageTypes, strings.Join(types[maxCoverageTypes:], ", "), graphschema.LoadRule()))
		types = types[:maxCoverageTypes]
	}
	for _, t := range types {
		inventory := int64(sum.ByType[t])
		if inventory == 0 {
			continue // nothing in the inventory for the graph to leave out
		}
		if isOnDemandType(t) {
			continue // readsOnDemand said so: no graph count can be compared
		}
		if runner == nil {
			out = append(out, fmt.Sprintf("whether the graph holds every %s asset could not be checked (this server has no graph count); the inventory holds %d", t, inventory))
			continue
		}
		loaded, err := loadedOfType(ctx, runner, t)
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("type", t).Msg("explore: graph coverage count unavailable")
			out = append(out, fmt.Sprintf("whether the graph holds every %s asset could not be checked (its graph count failed); the inventory holds %d", t, inventory))
			continue
		}
		if loaded < inventory {
			out = append(out, fmt.Sprintf("the graph holds %d of the inventory's %d %s assets: the load rule leaves the other %d out (zero-score with no traversed edge), "+
				"so a count or list of them here is short of the estate; %s counts the inventory",
				loaded, inventory, t, inventory-loaded, countedAt(t)))
		}
	}
	return out
}

// onDemandType is the asset type whose label Cypher cannot query: the
// package inventory is served on demand (graphstore refuses the Package
// label), so no graph count of it exists to compare.
const onDemandType = "package"

func isOnDemandType(t string) bool {
	return graphschema.LabelForAssetType(t) == graphschema.LabelForAssetType(onDemandType)
}

// readsOnDemand reports whether the answer is about packages: the query
// filters on the package type, or the question names it and the query
// reaches none of the types the question names.
func (f TypeFilter) readsOnDemand() bool {
	matched := func(t string) bool {
		return slices.Contains(f.Types, t) || slices.ContainsFunc(f.Patterns, func(p TypePattern) bool { return p.Matches(t) })
	}
	if f.Structured {
		return false
	}
	if matched(onDemandType) {
		return true
	}
	named := append(slices.Clone(f.Asked), f.Mentioned...)
	if !slices.ContainsFunc(named, isOnDemandType) {
		return false
	}
	return !slices.ContainsFunc(named, func(t string) bool {
		if isOnDemandType(t) {
			return false
		}
		l := graphschema.LabelForAssetType(t)
		return matched(t) || (l != graphschema.NodeAsset && slices.Contains(f.labels, l))
	})
}

// kubernetesGap says, for an answer that reads Kubernetes assets, which
// managed clusters no Kubernetes connector reads inside: their workloads were
// never collected, so a 0 there is no count. An account-limited credential is
// told about its own accounts' clusters only.
func kubernetesGap(ctx context.Context, inv InventoryCounter, f TypeFilter) []string {
	if !f.readsKubernetes() {
		return nil
	}
	if inv == nil {
		return []string{asset.ClusterCoverageUnreadGap}
	}
	r, err := inv.ClusterCoverage(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("explore: cluster coverage unavailable for the coverage caveat")
		return []string{asset.ClusterCoverageUnreadGap}
	}
	var keep func(asset.ClusterCoverage) bool
	if scope, scoped := estatescope.From(ctx); scoped {
		keep = func(c asset.ClusterCoverage) bool { return scope.Has(c.AccountID) }
	}
	if note := r.CollectionGap(keep); note != "" {
		return []string{note}
	}
	return nil
}

// readsKubernetes reports whether the filter reads an asset type only a
// Kubernetes connector collects: by a literal, a pattern, the K8sWorkload
// label, or a type the question names.
func (f TypeFilter) readsKubernetes() bool {
	if slices.Contains(f.labels, graphschema.NodeK8sWorkload) ||
		slices.ContainsFunc(f.Types, asset.IsKubernetesType) || slices.ContainsFunc(f.Asked, asset.IsKubernetesType) ||
		slices.ContainsFunc(f.Mentioned, asset.IsKubernetesType) {
		return true
	}
	label, _ := graphschema.NodeLabelByName(graphschema.NodeK8sWorkload)
	return slices.ContainsFunc(f.Patterns, func(p TypePattern) bool {
		return slices.ContainsFunc(label.AssetTypes, p.Matches)
	})
}

// loadedOfType counts the graph's nodes of one asset type, on the label the
// loader gives it.
func loadedOfType(ctx context.Context, runner CypherRunner, assetType string) (int64, error) {
	name := graphschema.LabelForAssetType(assetType)
	label, _ := graphschema.NodeLabelByName(name)
	q := "MATCH (n:" + graphschema.CypherLabel(name) + ") RETURN count(n) AS c"
	if slices.ContainsFunc(label.Props, func(p graphschema.Prop) bool { return p.Name == "type" }) {
		// assetType matched assetTypeName, so it is safe as a literal.
		q = "MATCH (n:" + graphschema.CypherLabel(name) + ") WHERE n.type = '" + assetType + "' RETURN count(n) AS c"
	}
	res, err := runner.RunCypher(ctx, q, 0, 0)
	if err != nil {
		return 0, fmt.Errorf("loadedOfType %s: %w", assetType, err)
	}
	if len(res.Rows) != 1 {
		return 0, fmt.Errorf("loadedOfType %s: %d count rows", assetType, len(res.Rows))
	}
	n, err := CountCell(res.Rows[0]["c"])
	if err != nil {
		return 0, fmt.Errorf("loadedOfType %s: %w", assetType, err)
	}
	return n, nil
}

// CountCell reads a count() cell, whatever integer type the engine returned.
func CountCell(v any) (int64, error) {
	switch n := v.(type) {
	case int64:
		return n, nil
	case int:
		return int64(n), nil
	case int32:
		return int64(n), nil
	case uint32:
		return int64(n), nil
	case uint64:
		return int64(n), nil
	case float64:
		return int64(n), nil
	}
	return 0, fmt.Errorf("count cell %v (%T) is not a number", v, v)
}
