package graphschema

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// assertPropsWellFormed checks one table's columns: each has a name, a Doc, a
// known Type, no empty enum, and no duplicate name.
func assertPropsWellFormed(t *testing.T, table string, props []Prop) {
	t.Helper()
	seen := map[string]bool{}
	for _, p := range props {
		assert.NotEmpty(t, p.Name, "%s: unnamed prop", table)
		assert.NotEmpty(t, p.Doc, "%s.%s has no Doc", table, p.Name)
		assert.NotEmpty(t, p.Type.DDLType(), "%s.%s has unknown type %q", table, p.Name, p.Type)
		assert.False(t, seen[p.Name], "%s.%s declared twice", table, p.Name)
		seen[p.Name] = true
		if p.Values != nil {
			assert.NotEmpty(t, p.Values, "%s.%s declares an empty Values set", table, p.Name)
		}
		for _, v := range p.Values {
			assert.NotEmpty(t, v, "%s.%s has an empty enum value", table, p.Name)
		}
	}
}

func TestNodeLabelsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range NodeLabels {
		assert.NotEmpty(t, n.Doc, "label %q has no Doc", n.Name)
		assert.NotEmpty(t, n.Props, "label %q has no props", n.Name)
		assert.False(t, seen[n.Name], "label %q declared twice", n.Name)
		seen[n.Name] = true
		require.NotEmpty(t, n.Props)
		assert.Equal(t, "id", n.Props[0].Name, "label %q: id must be the first column (primary key)", n.Name)
		assertPropsWellFormed(t, n.Name, n.Props)
	}
	for _, r := range Rels {
		assertPropsWellFormed(t, r.Name, r.Props)
		assert.True(t, seen[r.From], "rel %q FROM %q has no NodeLabels entry", r.Name, r.From)
		assert.True(t, seen[r.To], "rel %q TO %q has no NodeLabels entry", r.Name, r.To)
		assert.NotEmpty(t, r.Props, "rel %q declares no props", r.Name)
	}
}

func TestAssetTypesBelongToOneLabel(t *testing.T) {
	owner := map[string]string{}
	for _, n := range NodeLabels {
		for _, typ := range n.AssetTypes {
			assert.Empty(t, owner[typ], "asset type %q is on both %s and %s", typ, owner[typ], n.Name)
			owner[typ] = n.Name
		}
	}
	asset, ok := NodeLabelByName(NodeAsset)
	require.True(t, ok)
	assert.Nil(t, asset.AssetTypes, "Asset is the catch-all; listing types on it would read as exhaustive")
}

func TestPropTypeDDLType(t *testing.T) {
	for typ, want := range map[PropType]string{PropString: "STRING", PropInt: "INT32", PropFlag: "INT32", PropFloat: "DOUBLE", "bool": ""} {
		assert.Equal(t, want, typ.DDLType(), string(typ))
	}
}

// internet_hops enumerates the reach states; its upper bound is MaxReachDepth.
func TestInternetHopsValuesMatchReachDepth(t *testing.T) {
	last := propInetHops.Values[len(propInetHops.Values)-1]
	assert.Equal(t, strconv.Itoa(MaxReachDepth), last)
	assert.Len(t, propInetHops.Values, MaxReachDepth+3, "-2, -1, then 0..MaxReachDepth")
}

func TestQueryableNodeLabels(t *testing.T) {
	q := QueryableNodeLabels()
	assert.Equal(t, NodeAsset, q[0])
	for _, l := range q {
		_, ok := NodeLabelByName(l)
		assert.True(t, ok, "queryable label %q has no NodeLabels entry", l)
	}
	for _, l := range []string{NodePackage, NodeSubnet, NodeDNSZone, NodeIamPolicy} {
		assert.NotContains(t, q, l, "%s is reached by no loaded rel", l)
	}
}

func TestCypherLabel(t *testing.T) {
	assert.Equal(t, "`Group`", CypherLabel(NodeSSOGroup))
	assert.Equal(t, NodeAsset, CypherLabel(NodeAsset))
	assert.Equal(t, "Unknown", CypherLabel("Unknown"))
}

// The export carries nodes, rel props, edge type docs and a fingerprint over
// everything else, and keeps the v1 fields the frontend reads.
func TestExportJSONShape(t *testing.T) {
	b, err := ExportJSON()
	require.NoError(t, err)
	var doc struct {
		Fingerprint string `json:"fingerprint"`
		Nodes       []struct {
			Name  string `json:"name"`
			Props []struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"props"`
		} `json:"nodes"`
		Rels []struct {
			Name   string `json:"name"`
			From   string `json:"from"`
			To     string `json:"to"`
			Loaded bool   `json:"loaded"`
			Props  []any  `json:"props"`
		} `json:"rels"`
		EdgeTypes []struct {
			Type string `json:"type"`
			Rel  string `json:"rel"`
			Tier string `json:"tier"`
			Doc  string `json:"doc"`
		} `json:"edge_types"`
	}
	require.NoError(t, json.Unmarshal(b, &doc))
	fp, err := Fingerprint()
	require.NoError(t, err)
	assert.Len(t, fp, 16)
	assert.Equal(t, fp, doc.Fingerprint)
	assert.Len(t, doc.Nodes, len(NodeLabels))
	assert.Len(t, doc.Rels, len(Rels))
	assert.Len(t, doc.EdgeTypes, len(EdgeTypes))
	for _, r := range doc.Rels {
		assert.NotEmpty(t, r.Props, r.Name)
	}
}

func TestFingerprintTracksContent(t *testing.T) {
	before, err := Fingerprint()
	require.NoError(t, err)
	saved := NodeLabels[0].Doc
	NodeLabels[0].Doc = saved + " changed"
	after, err := Fingerprint()
	NodeLabels[0].Doc = saved
	require.NoError(t, err)
	assert.NotEqual(t, before, after)
}

func TestQueryableFlagProps(t *testing.T) {
	flags := QueryableFlagProps()
	for _, f := range []string{"exposed", "has_kev", "exploitable", "toxic_combo", "public", "expiring_soon", "grants_admin"} {
		assert.Contains(t, flags, f)
	}
	assert.NotContains(t, flags, "public_tier", "a graded column is not a flag")
}
