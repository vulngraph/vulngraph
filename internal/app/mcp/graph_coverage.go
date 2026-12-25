package mcp

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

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
)

// queryTypes names the asset types a query's text filters on, first
// occurrence order.
func queryTypes(text string) []string {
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

// prunedCoverage warns, for each asset type an answer filters on, when the
// graph holds fewer of that type than the inventory: the load rule leaves
// zero-score assets with no traversed edge out of the graph, so a Cypher or
// spec count or list of them is short of the estate, and nothing in the
// result says so. A comparison that cannot be read is said to be unknown,
// never left out: no warning would read as "the graph holds every one".
func (h *Handler) prunedCoverage(ctx context.Context, cypher GraphCypher, types []string) []string {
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
	if h.assetSummary == nil {
		return unknown("this server has no inventory count to compare")
	}
	sum, err := h.assetSummary.Summary(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("mcp: graph coverage inventory counts unavailable")
		return unknown("the inventory counts could not be read")
	}
	var out []string
	for _, t := range types {
		inventory := int64(sum.ByType[t])
		if inventory == 0 {
			continue // nothing in the inventory for the graph to leave out
		}
		if cypher == nil {
			out = append(out, fmt.Sprintf("whether the graph holds every %s asset could not be checked (this server has no graph count); the inventory holds %d", t, inventory))
			continue
		}
		loaded, err := loadedOfType(ctx, cypher, t)
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("type", t).Msg("mcp: graph coverage count unavailable")
			out = append(out, fmt.Sprintf("whether the graph holds every %s asset could not be checked (its graph count failed); the inventory holds %d", t, inventory))
			continue
		}
		if loaded < inventory {
			out = append(out, fmt.Sprintf("the graph holds %d of the inventory's %d %s assets: the load rule leaves the other %d out (zero-score with no traversed edge), "+
				"so a count or list of them here is short of the estate; get_asset_summary or list_assets type=%s counts the inventory",
				loaded, inventory, t, inventory-loaded, t))
		}
	}
	return out
}

// loadedOfType counts the graph's nodes of one asset type, on the label the
// loader gives it.
func loadedOfType(ctx context.Context, cypher GraphCypher, assetType string) (int64, error) {
	name := graphschema.LabelForAssetType(assetType)
	label, _ := graphschema.NodeLabelByName(name)
	q := "MATCH (n:" + graphschema.CypherLabel(name) + ") RETURN count(n) AS c"
	if slices.ContainsFunc(label.Props, func(p graphschema.Prop) bool { return p.Name == "type" }) {
		// assetType matched assetTypeName, so it is safe as a literal.
		q = "MATCH (n:" + graphschema.CypherLabel(name) + ") WHERE n.type = '" + assetType + "' RETURN count(n) AS c"
	}
	res, err := cypher.RunCypher(ctx, q, 0, 0)
	if err != nil {
		return 0, fmt.Errorf("loadedOfType %s: %w", assetType, err)
	}
	if len(res.Rows) != 1 {
		return 0, fmt.Errorf("loadedOfType %s: %d count rows", assetType, len(res.Rows))
	}
	n, err := countValue(res.Rows[0]["c"])
	if err != nil {
		return 0, fmt.Errorf("loadedOfType %s: %w", assetType, err)
	}
	return n, nil
}
