package graphstore

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

var (
	ddlNodeTable = regexp.MustCompile("(?s)CREATE NODE TABLE IF NOT EXISTS `?(\\w+)`?\\((.*?)\\);")
	ddlRelTable  = regexp.MustCompile("CREATE REL TABLE IF NOT EXISTS (\\w+)\\(FROM `?(\\w+)`? TO `?(\\w+)`?((?:, \\w+ \\w+)*)\\);")
)

// ddlNotInRegistry are DDL tables with no registry entry, and why.
var ddlNotInRegistry = map[string]string{
	"_SchemaMeta": "engine bookkeeping (schema version and build time), not graph data",
	"Edge":        "generic Asset→Asset fallback table; no edge type maps to it and nothing loads it",
	"DeployedBy":  "legacy Asset→Repo table; no edge type maps to it and nothing loads it",
}

// ddlColumns parses "name TYPE, name TYPE" into "name TYPE" strings, dropping
// the PRIMARY KEY clause.
func ddlColumns(body string) []string {
	var cols []string
	for c := range strings.SplitSeq(body, ",") {
		c = strings.Join(strings.Fields(c), " ")
		if c == "" || strings.HasPrefix(c, "PRIMARY KEY") {
			continue
		}
		cols = append(cols, c)
	}
	return cols
}

func registryColumns(props []graphschema.Prop) []string {
	cols := make([]string, 0, len(props))
	for _, p := range props {
		cols = append(cols, p.Name+" "+p.Type.DDLType())
	}
	return cols
}

func propNames(props []graphschema.Prop) []string {
	names := make([]string, 0, len(props))
	for _, p := range props {
		names = append(names, p.Name)
	}
	return names
}

// TestNodeAndRelPropsMatchDDL pins the graphschema registry, which the prompts,
// tool descriptions and graph-schema.json are generated from, to the graph engine
// DDL and the COPY column specs, in both directions and with types. A column
// the registry lacks is invisible to agents; one the DDL lacks is advertised
// and fails at query time.
func TestNodeAndRelPropsMatchDDL(t *testing.T) {
	nodes := map[string]graphschema.NodeLabel{}
	for _, n := range graphschema.NodeLabels {
		nodes[n.Name] = n
	}
	ddlNodes := ddlNodeTable.FindAllStringSubmatch(schemaDDL, -1)
	require.NotEmpty(t, ddlNodes, "node table regex rotted")
	seenNodes := map[string]bool{}
	for _, m := range ddlNodes {
		name := m[1]
		if _, exempt := ddlNotInRegistry[name]; exempt {
			continue
		}
		seenNodes[name] = true
		n, ok := nodes[name]
		if !assert.True(t, ok, "DDL node table %q has no graphschema.NodeLabels entry", name) {
			continue
		}
		assert.Equal(t, ddlColumns(m[2]), registryColumns(n.Props), "node table %q: registry props differ from DDL", name)
	}
	for name := range nodes {
		assert.True(t, seenNodes[name], "registry label %q has no CREATE NODE TABLE in schemaDDL", name)
	}

	rels := map[string]graphschema.Rel{}
	for _, r := range graphschema.Rels {
		rels[r.Name] = r
	}
	ddlRels := ddlRelTable.FindAllStringSubmatch(schemaDDL, -1)
	require.Len(t, ddlRels, strings.Count(schemaDDL, "CREATE REL TABLE"), "rel table regex missed a statement")
	seenRels := map[string]bool{}
	for _, m := range ddlRels {
		name := m[1]
		if _, exempt := ddlNotInRegistry[name]; exempt {
			continue
		}
		seenRels[name] = true
		r, ok := rels[name]
		if !assert.True(t, ok, "DDL rel table %q has no graphschema.Rels entry", name) {
			continue
		}
		assert.Equal(t, [2]string{m[2], m[3]}, [2]string{r.From, r.To}, "rel %q endpoints", name)
		assert.Equal(t, ddlColumns(m[4]), registryColumns(r.Props), "rel %q: registry props differ from DDL", name)
	}
	for name := range rels {
		assert.True(t, seenRels[name], "registry rel %q has no CREATE REL TABLE in schemaDDL", name)
	}

	// COPY column specs: the node CSV headers and the loaded rels' prop columns.
	for label, cols := range nodeCSVCols {
		n, ok := nodes[label]
		if assert.True(t, ok, "nodeCSVCols label %q has no registry entry", label) {
			assert.Equal(t, propNames(n.Props), cols, "nodeCSVCols[%s] differs from the registry", label)
		}
	}
	for rel, spec := range engineRelSpec {
		cols := make([]string, 0, len(spec.prop))
		for _, p := range spec.prop {
			cols = append(cols, p.col)
		}
		assert.Equal(t, propNames(rels[rel].Props), cols, "engineRelSpec[%s] columns differ from the registry", rel)
	}
}

// TestNodeLabelRegistryMatchesLoader pins the registry's AssetTypes and
// Reserved flags to the loader's assetTypeToNode and cypherReservedLabels.
func TestNodeLabelRegistryMatchesLoader(t *testing.T) {
	declared := map[string]string{}
	for _, n := range graphschema.NodeLabels {
		for _, typ := range n.AssetTypes {
			declared[typ] = n.Name
		}
		assert.Equal(t, cypherReservedLabels[n.Name], n.Reserved, "label %q Reserved", n.Name)
	}
	for typ, label := range assetTypeToNode {
		if label == NodeAsset {
			assert.Empty(t, declared[typ], "%q loads as Asset but the registry puts it on %s", typ, declared[typ])
			continue
		}
		assert.Equal(t, label, declared[typ], "asset type %q", typ)
	}
	for typ, label := range declared {
		assert.Equal(t, label, NodeLabelFor(typ), "registry puts %q on %s", typ, label)
	}
	for label := range cypherReservedLabels {
		n, ok := graphschema.NodeLabelByName(label)
		assert.True(t, ok && n.Reserved, "reserved label %q is not Reserved in the registry", label)
	}
}
