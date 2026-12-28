package invariants

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Q, the Cypher coverage sweep: on every node label, a query that filters an
// asset type the graph holds none of (the inventory holds some) with each
// comparison Cypher offers (=, CONTAINS, STARTS WITH, =~) must carry the
// graph-coverage caveat. A label with no type property is filtered on its id,
// since the label alone names its type. Without the caveat a 0 reads as
// "none in the estate".
func TestQ_CypherCoverageWarnsOnEveryLabelAndComparison(t *testing.T) {
	cat, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range graphschema.QueryableNodeLabels() {
		label, _ := graphschema.NodeLabelByName(name)
		types := label.AssetTypes
		if label.Name == graphschema.NodeAsset {
			types = []string{"ec2_instance", "security_group", "elastic_ip", "kms_key"}
		}
		// A type the load rule always keeps, or a sentinel the graph seeds,
		// is never short of the inventory.
		types = slices.DeleteFunc(slices.Clone(types), func(t string) bool {
			return strings.Contains(graphschema.LoadRule(), t) || graphschema.IsSentinelNodeType(t)
		})
		if len(types) == 0 {
			continue
		}
		hasType := slices.ContainsFunc(label.Props, func(p graphschema.Prop) bool { return p.Name == "type" })
		for _, op := range []string{"=", "CONTAINS", "STARTS WITH", "=~"} {
			var failures []string
			for _, typ := range types {
				q := coverageQuery(label.Name, hasType, op, typ)
				w := explore.PrunedCoverage(context.Background(), oneType{typ}, zeroGraph{}, explore.CoverageTypes(q), func(string) string { return "the Assets page" })
				all := strings.Join(w, "\n")
				if !strings.Contains(all, typ) && !strings.Contains(all, "cannot read") {
					failures = append(failures, fmt.Sprintf("%s: %q (the graph holds 0 of 5)", typ, q))
				}
			}
			expectStatic(t, cat, "Q:"+label.Name+" "+op, failures)
		}
	}
}

func coverageQuery(label string, hasType bool, op, typ string) string {
	if !hasType {
		typ = "acme-" + typ // an id: the label is the only type filter
	}
	value := typ
	switch op {
	case "CONTAINS":
		value = typ[1 : len(typ)-1]
	case "STARTS WITH":
		value = typ[:len(typ)-1]
	case "=~":
		value = typ + ".*"
	}
	prop := "type"
	if !hasType {
		prop = "id"
	}
	return fmt.Sprintf("MATCH (n:%s) WHERE n.%s %s '%s' RETURN count(n) AS c", graphschema.CypherLabel(label), prop, op, value)
}

// oneType is an inventory of five assets of one type.
type oneType struct{ typ string }

func (o oneType) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{o.typ: 5}}, nil
}

func (oneType) ClusterCoverage(context.Context) (asset.ClusterCoverageReport, error) {
	return asset.ClusterCoverageReport{}, nil
}

// zeroGraph holds no node of any type.
type zeroGraph struct{}

func (zeroGraph) RunCypher(context.Context, string, int, int) (explore.Result, error) {
	return explore.Result{Rows: []map[string]any{{"c": int64(0)}}, Columns: []string{"c"}}, nil
}

// expectStatic reports a static check against exempt.yaml as the
// integration suite does: an expected failure must still fail.
func expectStatic(t *testing.T, cat Catalogue, id string, failures []string) {
	t.Helper()
	e, exempt := cat.Exemption(id)
	switch {
	case exempt && e.ExpectedFail != "" && len(failures) == 0:
		t.Errorf("%s: unexpected pass: expected to fail (%s); remove its exempt.yaml entry with the fix", id, e.ExpectedFail)
	case exempt:
	case len(failures) > 0:
		t.Errorf("%s:\n  %s", id, strings.Join(failures, "\n  "))
	}
}
