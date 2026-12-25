package graphschema

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExportExamplesJSONIsFresh(t *testing.T) {
	want, err := ExportExamplesJSON()
	require.NoError(t, err)
	got, err := os.ReadFile("../../frontend/src/generated/cypher-examples.json")
	require.NoError(t, err, "generated file missing — run `go run ./cmd/graphschema-gen`")
	require.Equal(t, string(want), string(got),
		"frontend/src/generated/cypher-examples.json is stale — run `go run ./cmd/graphschema-gen`")
}

func TestCypherExamplesWellFormed(t *testing.T) {
	ex := CypherExamples()
	require.GreaterOrEqual(t, len(ex), 50)
	seen := map[string]bool{}
	for _, e := range ex {
		assert.False(t, seen[e.ID], "example id %q is used twice", e.ID)
		seen[e.ID] = true
		assert.NotEmpty(t, e.Title, e.ID)
		assert.NotEmpty(t, e.Description, e.ID)
		assert.NotEmpty(t, e.Category, e.ID)
		assert.Contains(t, e.Cypher, "MATCH", e.ID)
		assert.Equal(t, ExampleSourceCatalogue, e.Source, e.ID)
		assert.NotContains(t, e.Cypher+e.Description, "{{", "%s: unresolved placeholder", e.ID)
	}
}

func TestScoreBandPlaceholders(t *testing.T) {
	ex, err := loadExamples([]byte(`[{"id":"x","cypher":"WHERE a.score >= {{min_score.high}}","description":"≥ {{min_score.page}}"}]`))
	require.NoError(t, err)
	assert.Equal(t, "WHERE a.score >= 61", ex[0].Cypher)
	assert.Equal(t, "≥ 81", ex[0].Description)

	_, err = loadExamples([]byte(`[{"id":"x","cypher":"{{min_score.nope}}"}]`))
	require.Error(t, err)
	_, err = loadExamples([]byte(`not json`))
	require.Error(t, err)
	require.True(t, strings.Contains(string(examplesJSON), "{{min_score."), "the catalogue no longer uses a band placeholder; drop ScoreBandMins")
}

// k8sAnchor matches what makes a UNION branch read only Kubernetes data: a
// K8sWorkload label or rel, or a type equality on a k8s_ type.
var k8sAnchor = regexp.MustCompile(`K8sWorkload|K8sServiceAccount|\.type\s*=\s*'k8s_`)

// k8sTypeList matches a `.type IN [...]` list, to check every entry is k8s_.
var k8sTypeList = regexp.MustCompile(`\.type\s+IN\s+\[([^\]]*)\]`)

// readsOnlyK8s reports whether one UNION branch can only return rows from a
// kubernetes connector.
func readsOnlyK8s(branch string) bool {
	if k8sAnchor.MatchString(branch) {
		return true
	}
	m := k8sTypeList.FindStringSubmatch(branch)
	if m == nil {
		return false
	}
	for _, item := range strings.Split(m[1], ",") {
		if !strings.HasPrefix(strings.Trim(strings.TrimSpace(item), "'"), "k8s_") {
			return false
		}
	}
	return true
}

// The console says an example "returns nothing until a kubernetes connector
// is added". That is only true when every branch of the query reads
// Kubernetes data: "Exposure not measured" and "Exposed assets no repo
// declares" also return cloud assets and roles, so the note made a reader
// skip real results.
func TestRequiresConnectorOnlyOnQueriesThatNeedIt(t *testing.T) {
	for _, e := range CypherExamples() {
		if e.RequiresConnector == "" {
			continue
		}
		require.Equal(t, "kubernetes", e.RequiresConnector, "%s: only kubernetes is modelled here; extend readsOnlyK8s for a new type", e.ID)
		for i, branch := range strings.Split(e.Cypher, "UNION") {
			assert.True(t, readsOnlyK8s(branch),
				"%s: branch %d returns rows without a kubernetes connector, so requires_connector hides real results", e.ID, i)
		}
	}
}

// CypherExamples hands out a copy: a caller cannot edit the catalogue.
func TestCypherExamplesIsACopy(t *testing.T) {
	a := CypherExamples()
	a[0].Title = "changed"
	assert.NotEqual(t, "changed", CypherExamples()[0].Title)
}
