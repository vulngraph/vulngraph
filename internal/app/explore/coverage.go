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

// QueryTypes names the asset types a query's text filters on, first
// occurrence order.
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
	return out
}

// CoverageTypes is QueryTypes less the types the query's own filter keeps
// whole in the graph: the load rule always keeps a world-open security group,
// so a security group query filtered to public_tier 1 reads every one.
func CoverageTypes(text string) []string {
	types := QueryTypes(text)
	if worldOpenFilter.MatchString(text) {
		types = slices.DeleteFunc(types, func(t string) bool { return t == "security_group" })
	}
	return types
}

// PrunedCoverage warns, for each asset type an answer filters on, when the
// graph holds fewer of that type than the inventory. countedAt names where
// the inventory of a type is counted on the caller's surface. A comparison
// that cannot be read is said to be unknown, never left out: no warning would
// read as "the graph holds every one".
func PrunedCoverage(ctx context.Context, inv InventoryCounter, runner CypherRunner, types []string, countedAt func(assetType string) string) []string {
	types = slices.DeleteFunc(slices.Clone(types), func(t string) bool { return !assetTypeName.MatchString(t) })
	if len(types) == 0 {
		return nil
	}
	if len(types) > maxCoverageTypes {
		types = types[:maxCoverageTypes]
	}
	unknown := func(reason string) []string {
		return []string{fmt.Sprintf("whether the graph holds every %s asset could not be checked (%s): "+
			"the graph loads only some assets (%s), so a count or list here may be short of the inventory",
			strings.Join(types, ", "), reason, graphschema.LoadRule)}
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
	var out []string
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
