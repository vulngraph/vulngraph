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
)

var (
	// tsTemplate is a TypeScript template literal, escape-aware (the
	// reserved-label form :\`Group\` carries escaped backticks).
	tsTemplate      = regexp.MustCompile("(?s)`(?:\\\\.|[^`\\\\])*`")
	tsInterpolation = regexp.MustCompile(`\$\{[^}]*\}`)
)

// frontendCypher returns every Cypher template literal in the files the
// frontend graphSchemaPin vitest covers: the routes and the query library.
func frontendCypher(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("../../../frontend/src/routes/*.tsx")
	require.NoError(t, err)
	files = append(files, "../../../frontend/src/lib/queryLibrary.ts")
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
// product ships — the named queries Ladybug runs and the frontend's presets and
// route queries — and requires zero issues. A false positive here would teach
// agents to distrust validate_cypher; a true positive is a broken query.
// Inventory named queries are served from ClickHouse, not run as Cypher, so
// their Package traversals are correct where they run.
func TestCypherLintCorpusIsClean(t *testing.T) {
	corpus := map[string]string{}
	for _, q := range NamedQueries {
		if !q.Inventory {
			corpus["named "+q.Name] = q.Query
		}
	}
	fe := frontendCypher(t)
	require.Greater(t, len(fe), 10, "frontend extraction found too few templates — regex rotted")
	for k, q := range fe {
		corpus[k] = q
	}
	for name, q := range corpus {
		issues := cypherlint.Lint(q)
		assert.Empty(t, issues, "%s: %s", name, cypherlint.Summary(issues))
	}
}
