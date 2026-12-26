package graphschema

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// digestCharCap keeps the digest under about 4k tokens (≈4 chars a token), so
// an agent can afford to read it before every session. Raise it deliberately.
// 16500: the IamRole admin signal (is_admin, admin_known).
// 16650: admin_unless_scp beside it.
// 16654: the merged batch's library notes.
// 16941: internet_hops says a possible-tier exposure reads 1, and which
// exposure edge to match instead (ExposedToInternetK8sWorkload on a K8sWorkload);
// max_score is not a container image's risk.
// 16945: k8s_cronjob in the K8sWorkload label's doc.
// 16970: RunsImage and RunsImageAsset list their confirmed property.
const digestCharCap = 16970

func TestDigestSizeCap(t *testing.T) {
	assert.LessOrEqual(t, len(Digest()), digestCharCap, "the agent digest outgrew its cap")
}

func TestDigestExamplesExist(t *testing.T) {
	require.Len(t, DigestExampleIDs, 10)
	d := Digest()
	for _, id := range DigestExampleIDs {
		ex, ok := ExampleByID(id)
		require.True(t, ok, "digest example %q is not in the catalogue", id)
		assert.Contains(t, d, strings.TrimSpace(ex.Cypher))
	}
}

func TestDigestCoversSchema(t *testing.T) {
	d := Digest()
	assert.Contains(t, d, NodeLabelBlock())
	for _, r := range Rels {
		line := "- " + r.Name + ": "
		if r.Loaded {
			assert.Contains(t, d, line+CypherLabel(r.From)+"→"+CypherLabel(r.To), r.Name)
		} else {
			assert.NotContains(t, d, line, "unloaded rel %q advertised", r.Name)
		}
	}
	for _, rule := range QueryRules() {
		assert.Contains(t, d, rule)
	}
	fp, err := Fingerprint()
	require.NoError(t, err)
	assert.Contains(t, d, fp)
}

func TestLabelDigest(t *testing.T) {
	d, ok := LabelDigest("iamrole")
	require.True(t, ok)
	assert.Contains(t, d, "# IamRole")
	assert.Contains(t, d, "trust_entry STRING:")
	assert.Contains(t, d, "(Asset)-[:HasRole]->(IamRole)")
	assert.Contains(t, d, "(IamRole)-[:HasPolicy]->(IamPolicy)")
	assert.Contains(t, d, "NOT LOADED")

	d, ok = LabelDigest(NodeSSOGroup)
	require.True(t, ok)
	assert.Contains(t, d, "# `Group`")

	d, ok = LabelDigest(NodePackage)
	require.True(t, ok)
	assert.Contains(t, d, "NOT queryable")

	_, ok = LabelDigest("Nope")
	assert.False(t, ok)
}

func TestShorten(t *testing.T) {
	for _, tt := range []struct {
		in   string
		max  int
		want string
	}{
		{"short", 6, "short."},
		{"First sentence. Second one.", 40, "First sentence."},
		{"First sentence. Second one.", 6, "First…"},
		{"a b c d e f g h", 6, "a b c…"},
		{"ééééééééé", 7, "ééé…"}, // never splits a rune
	} {
		assert.Equal(t, tt.want, shorten(tt.in, tt.max), tt.in)
	}
}

func TestMarkdownDocIsCurrent(t *testing.T) {
	got, err := os.ReadFile("../../" + MarkdownDocPath)
	require.NoError(t, err, "run `go run ./cmd/graphschema-gen`")
	require.Equal(t, MarkdownDoc(), string(got), MarkdownDocPath+" is stale — run `go run ./cmd/graphschema-gen`")
}

func TestMarkdownDocCoversRegistry(t *testing.T) {
	doc := MarkdownDoc()
	for _, n := range NodeLabels {
		assert.Contains(t, doc, "\n### "+n.Name+"\n")
		for _, p := range n.Props {
			assert.Contains(t, doc, "| `"+p.Name+"` | "+string(p.Type)+" |")
		}
	}
	for _, r := range Rels {
		assert.Contains(t, doc, "| `"+r.Name+"` | "+r.From+" → "+r.To+" |")
	}
	for _, ex := range CypherExamples() {
		assert.Contains(t, doc, "(`"+ex.ID+"`)")
	}
}
