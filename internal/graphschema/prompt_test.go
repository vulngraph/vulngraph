package graphschema

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every queryable label is worded from the registry, and the block advertises
// nothing a loaded rel does not reach.
func TestNodeLabelDocsMatchQueryableLabels(t *testing.T) {
	queryable := map[string]bool{}
	for _, l := range QueryableNodeLabels() {
		queryable[l] = true
		n, ok := NodeLabelByName(l)
		require.True(t, ok, "queryable label %q has no registry entry", l)
		assert.NotEmpty(t, n.Doc, "queryable label %q has no Doc", l)
	}
	for _, unfed := range []string{NodeSubnet, NodeDNSZone, NodeIamPolicy} {
		assert.False(t, queryable[unfed], "%s is reached by no loaded rel", unfed)
	}
	block := NodeLabelBlock()
	for l := range queryable {
		assert.Contains(t, block, "- "+l+": ")
	}
	assert.Contains(t, block, "backtick-escaped as `Group`")
}

// nodeLabelBlockCharCap bounds the generated node section. It is about 1.4k
// tokens today and sits in every NL→Cypher and chat request, so growth past
// the cap must be a measured decision: raise it deliberately, or shorten docs.
const nodeLabelBlockCharCap = 7000

func TestNodeLabelBlockSizeCap(t *testing.T) {
	assert.LessOrEqual(t, len(NodeLabelBlock()), nodeLabelBlockCharCap,
		"the generated node section outgrew its cap — shorten prop docs or raise the cap deliberately")
}

// labelSection returns the block's lines for one label, up to the next label.
func labelSection(block, label string) string {
	start := strings.Index(block, "\n- "+label+": ")
	if start < 0 {
		return ""
	}
	rest := block[start+1:]
	if end := strings.Index(rest, "\n- "); end >= 0 {
		return rest[:end]
	}
	return rest
}

// Every queryable label's every registry property is rendered under it with
// its graph engine type, and no unqueryable label gets a section.
func TestNodeLabelBlockCoversRegistry(t *testing.T) {
	block := NodeLabelBlock()
	queryable := map[string]bool{}
	for _, l := range QueryableNodeLabels() {
		queryable[l] = true
		n, _ := NodeLabelByName(l)
		section := labelSection(block, l)
		require.NotEmpty(t, section, "label %q has no section", l)
		for _, p := range n.Props {
			assert.Contains(t, section, p.Name+" "+promptType(p.Type), "label %q: prop %q missing", l, p.Name)
		}
	}
	for _, n := range NodeLabels {
		if !queryable[n.Name] {
			assert.NotContains(t, block, "\n- "+n.Name+": ", "unqueryable label %q is advertised", n.Name)
			assert.Contains(t, block, n.Name, "unqueryable label %q is not named as NOT queryable", n.Name)
		}
	}
	assert.Contains(t, block, "id STRING: primary key: dataclass:<classification>")
	assert.Contains(t, block, "[values: public, mixed, federated, cross_account, same_account, service]")
}
