package graphschema

import (
	"os"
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

// CypherExamples hands out a copy: a caller cannot edit the catalogue.
func TestCypherExamplesIsACopy(t *testing.T) {
	a := CypherExamples()
	a[0].Title = "changed"
	assert.NotEqual(t, "changed", CypherExamples()[0].Title)
}
