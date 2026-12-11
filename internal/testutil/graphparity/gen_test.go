package graphparity

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

func sampleValues() map[string][]string {
	assets, _, _ := SyntheticGraph(3, 5, 5)
	v := map[string][]string{}
	for _, a := range assets {
		v["id"] = append(v["id"], a.ID)
		v["name"] = append(v["name"], a.Name)
		v["type"] = append(v["type"], a.Type)
	}
	return v
}

// Every generated query, and every reduction Shrink offers, parses with
// internal/cypher: the harness compares engines, not the generator's syntax.
func TestGeneratedQueriesParse(t *testing.T) {
	g := NewGenerator(1, sampleValues())
	kinds := map[string]int{}
	for range 3000 {
		q := g.Next()
		_, err := cypher.Parse(q.Text)
		require.NoError(t, err, q.Text)
		for _, s := range Shrink(q) {
			_, err := cypher.Parse(s.Text)
			require.NoError(t, err, "shrink of %s: %s", q.Text, s.Text)
		}
		for _, k := range []string{"OPTIONAL MATCH", "WITH", "UNWIND", "ORDER BY", "LIMIT", "SKIP", "SHORTEST", "CASE", "DISTINCT", "collect(", "count(", "STARTS WITH", " IN [", "IS NULL", "NOT ", " OR ", "*1..", "*2..", "$p"} {
			if strings.Contains(q.Text, k) {
				kinds[k]++
			}
		}
		if q.Params != nil {
			for name := range q.Params {
				assert.Contains(t, q.Text, "$"+name, "a bound parameter the text uses")
			}
		}
	}
	for k, n := range kinds {
		assert.Greater(t, n, 20, "the generator reaches %q", k)
	}
}

func TestGeneratorIsDeterministic(t *testing.T) {
	a, b := NewGenerator(9, sampleValues()), NewGenerator(9, sampleValues())
	for range 200 {
		require.Equal(t, a.Next().Text, b.Next().Text)
	}
}

func TestSyntheticGraphIsDeterministic(t *testing.T) {
	a1, e1, s1 := SyntheticGraph(4, 10, 10)
	a2, e2, s2 := SyntheticGraph(4, 10, 10)
	require.Equal(t, a1, a2)
	require.Equal(t, e1, e2)
	require.Equal(t, s1, s2)
}
