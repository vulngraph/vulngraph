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
// load rule (graphschema.LoadRule) leaves some inventory assets out of the
// graph, so a count or list of a type it prunes is short of the estate, and
// nothing in the result says so.

// InventoryCounter counts the inventory by asset type. asset.Service
// implements it.
type InventoryCounter interface {
	Summary(ctx context.Context) (asset.Summary, error)
}

// maxCoverageTypes bounds the asset types one answer's coverage check reads,
// each one graph count.
const maxCoverageTypes = 5

// typeLiteral matches an asset type a query or spec filters on: {type:'x'},
// type = 'x', or a type IN ['x', 'y'] list.
var (
	typeLiteral = regexp.MustCompile(`(?i)\btype\s*(?::|=)\s*['"]([a-z0-9_]+)['"]`)
	typeInList  = regexp.MustCompile(`(?i)\btype\s+IN\s*\[([^\]]*)\]`)
	typeWord    = regexp.MustCompile(`['"]([a-z0-9_]+)['"]`)
	// assetTypeName is the shape of an asset type, safe as a Cypher literal.
	assetTypeName = regexp.MustCompile(`^[a-z0-9_]+$`)
	// worldOpenFilter is a filter to world-open security groups (public_tier
	// 1), which the load rule always keeps.
	worldOpenFilter = regexp.MustCompile(`(?i)\bpublic_tier\s*(?:(?::|=)\s*1|>=\s*1|>\s*0)\b`)
)

// QueryTypes names the asset types a query's text filters on by literal,
// first occurrence order.
func QueryTypes(text string) []string {
	var out []string
	add := func(t string) {
		t = strings.ToLower(t)
		if !slices.Contains(out, t) && !graphschema.IsSentinelNodeType(t) {
			out = append(out, t)
		}
	}
	for _, m := range typeLiteral.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range typeInList.FindAllStringSubmatch(text, -1) {
		for _, w := range typeWord.FindAllStringSubmatch(m[1], -1) {
			add(w[1])
		}
	}
	literals, _, _ := typePatterns(text)
	for _, t := range literals {
		add(t)
	}
	return out
}

// CoverageTypes is the type filter a query's text applies, less the types the
// query's own filter keeps whole in the graph: the load rule always keeps a
// world-open security group, so a security group query filtered to
// public_tier 1 reads every one.
func CoverageTypes(text string) TypeFilter {
	_, patterns, opaque := typePatterns(text)
	f := TypeFilter{Types: QueryTypes(text), Patterns: patterns, Opaque: opaque}
	for _, m := range nodeLabel.FindAllStringSubmatch(text, -1) {
		f.labels = append(f.labels, m[1])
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
	if f.Empty() {
		return nil
	}
	var out []string
	if len(f.Opaque) > 0 {
		out = append(out, fmt.Sprintf("the query filters the asset type in a form the coverage check cannot read (%s): "+
			"the graph loads only some assets (%s), so a count or list here may be short of the inventory, and a 0 does not mean none in the estate",
			strings.Join(f.Opaque, "; "), graphschema.LoadRule))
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
			strings.Join(names, ", "), reason, graphschema.LoadRule))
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
		types = append(types, t)
	}
	if len(types) > maxCoverageTypes {
		out = append(out, fmt.Sprintf("the query reads %d asset types and only %d were checked against the inventory (not %s): "+
			"the graph loads only some assets (%s), so a count or list of them here may be short of the inventory",
			len(types), maxCoverageTypes, strings.Join(types[maxCoverageTypes:], ", "), graphschema.LoadRule))
		types = types[:maxCoverageTypes]
	}
	for _, t := range types {
		inventory := int64(sum.ByType[t])
		if inventory == 0 {
			continue // nothing in the inventory for the graph to leave out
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
