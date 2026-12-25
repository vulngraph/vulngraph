package graphstore

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/cypherlint"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

var (
	// tsTemplate is a TypeScript template literal, escape-aware (the
	// reserved-label form :\`Group\` carries escaped backticks).
	tsTemplate      = regexp.MustCompile("(?s)`(?:\\\\.|[^`\\\\])*`")
	tsInterpolation = regexp.MustCompile(`\$\{[^}]*\}`)
)

// routeCypher returns every Cypher template literal hand-written in the
// frontend routes, the files the graphSchemaPin vitest covers. The example
// library is not among them: it is the graphschema catalogue.
func routeCypher(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("../../../frontend/src/routes/*.tsx")
	require.NoError(t, err)
	out := map[string]string{}
	for _, f := range files {
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		for _, lit := range tsTemplate.FindAllString(string(src), -1) {
			if !strings.Contains(lit, "MATCH ") {
				continue
			}
			q := strings.ReplaceAll(lit[1:len(lit)-1], "\\`", "`")
			q = tsInterpolation.ReplaceAllString(q, "0")
			head, _, _ := strings.Cut(strings.TrimSpace(q), "\n")
			out[filepath.Base(f)+": "+head] = q
		}
	}
	return out
}

// TestCypherLintCorpusIsClean runs the schema linter over every Cypher query the
// product ships — the worked examples and named queries agents are shown
// (AgentExamples) and the frontend's hand-written route queries — and requires
// zero issues. A false positive here would teach agents to distrust
// validate_cypher; a true positive is a broken query.
func TestCypherLintCorpusIsClean(t *testing.T) {
	corpus := map[string]string{}
	examples := AgentExamples()
	require.Greater(t, len(examples), len(graphschema.CypherExamples()), "named queries missing from AgentExamples")
	for _, ex := range examples {
		corpus[ex.Source+" "+ex.ID] = ex.Cypher
	}
	routes := routeCypher(t)
	require.NotEmpty(t, routes, "route extraction found no templates — regex rotted")
	for k, q := range routes {
		corpus[k] = q
	}
	for name, q := range corpus {
		issues := cypherlint.Lint(q)
		assert.Empty(t, issues, "%s: %s", name, cypherlint.Summary(issues))
	}
}

// AgentExamples carries every executable named query, tagged, and no
// inventory one, whose Query is not runnable Cypher.
func TestAgentExamplesIncludeExecutableNamedQueries(t *testing.T) {
	byID := map[string]graphschema.Example{}
	for _, ex := range AgentExamples() {
		_, dup := byID[ex.ID]
		require.False(t, dup, "example id %q is used twice", ex.ID)
		byID[ex.ID] = ex
	}
	for _, q := range NamedQueries {
		ex, ok := byID[q.Name]
		if q.Inventory || q.GoWalk {
			require.False(t, ok, "%q does not run its Query text and must not be offered as Cypher", q.Name)
			continue
		}
		require.True(t, ok, "named query %q missing", q.Name)
		require.Equal(t, graphschema.ExampleSourceNamedQuery, ex.Source)
		require.Equal(t, q.Query, ex.Cypher)
	}
}
