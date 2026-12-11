package main

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// hop is one relationship of a catalogue query, written src → dst whichever
// way the arrow was drawn.
type hop struct {
	src, dst string
	rels     []string
}

// query is the part of a catalogue Cypher a pattern restates: its hops, each
// node variable's label and inline properties, and its WHERE filters.
type query struct {
	hops   []hop
	labels map[string]string
	props  map[string]string // var → "exposed: 1" or "id: 'internet'"
	types  map[string]string // var → value of `var.type = '…'`
	differ [2]string         // `a.id <> b.id`
}

var (
	nodeRE  = regexp.MustCompile(`^\(\s*(\w*)\s*(?::(\w+))?\s*(?:\{([^}]*)\})?\s*\)`)
	relRE   = regexp.MustCompile(`^(<?-)\[\s*\w*\s*:([\w|]+)\s*\](->|-)`)
	typeRE  = regexp.MustCompile(`^(\w+)\.type = '(\w+)'$`)
	differE = regexp.MustCompile(`^(\w+)\.id <> (\w+)\.id$`)
)

// parseQuery reads the MATCH/WHERE shape the guided questions use and returns
// an error on anything else, so a catalogue edit it cannot read is not skipped.
func parseQuery(cypher string) (query, error) {
	q := query{labels: map[string]string{}, props: map[string]string{}, types: map[string]string{}}
	anon := 0
	node := func(text string) (string, string, error) {
		m := nodeRE.FindStringSubmatch(text)
		if m == nil {
			return "", "", fmt.Errorf("cannot read a node at %q", text)
		}
		v := m[1]
		if v == "" {
			anon++
			v = "_" + strconv.Itoa(anon)
		}
		if m[2] != "" {
			if q.labels[v] != "" && q.labels[v] != m[2] {
				return "", "", fmt.Errorf("%s has two labels", v)
			}
			q.labels[v] = m[2]
		}
		if m[3] != "" {
			q.props[v] = strings.TrimSpace(m[3])
		}
		return v, text[len(m[0]):], nil
	}
	for _, line := range strings.Split(cypher, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "MATCH "):
			prev, rest, err := node(strings.TrimPrefix(line, "MATCH "))
			if err != nil {
				return q, err
			}
			for rest != "" {
				m := relRE.FindStringSubmatch(rest)
				if m == nil || (m[1] == "-") == (m[3] == "-") {
					return q, fmt.Errorf("cannot read a directed relationship at %q", rest)
				}
				var next string
				if next, rest, err = node(rest[len(m[0]):]); err != nil {
					return q, err
				}
				h := hop{src: prev, dst: next, rels: strings.Split(m[2], "|")}
				if m[1] == "<-" {
					h.src, h.dst = next, prev
				}
				q.hops = append(q.hops, h)
				prev = next
			}
		case strings.HasPrefix(line, "WHERE "):
			for _, cond := range strings.Split(strings.TrimPrefix(line, "WHERE "), " AND ") {
				if m := typeRE.FindStringSubmatch(cond); m != nil {
					q.types[m[1]] = m[2]
				} else if m := differE.FindStringSubmatch(cond); m != nil {
					q.differ = [2]string{m[1], m[2]}
				} else {
					return q, fmt.Errorf("cannot read the filter %q", cond)
				}
			}
		case strings.HasPrefix(line, "RETURN "), strings.HasPrefix(line, "ORDER BY "), strings.HasPrefix(line, "LIMIT "), line == "":
		default:
			return q, fmt.Errorf("cannot read the clause %q", line)
		}
	}
	return q, nil
}

// Each pattern restates its example's query hop for hop: the same rels in the
// same direction between nodes with the same labels, inline properties, type
// filters and distinctness. Otherwise the highlight would answer a different
// question from the Cypher shown beside it.
func TestQuestionPatternsMatchTheirCypher(t *testing.T) {
	cypher := map[string]string{}
	for _, ex := range graphschema.CypherExamples() {
		cypher[ex.ID] = ex.Cypher
	}
	for _, p := range patterns {
		t.Run(p.example, func(t *testing.T) {
			require.Contains(t, cypher, p.example)
			q, err := parseQuery(cypher[p.example])
			require.NoError(t, err)
			require.Len(t, q.hops, len(p.steps)-1, "every hop of the query is in the pattern")

			vars := make([]string, len(p.steps))
			used := map[int]bool{}
			for i := 1; i < len(p.steps); i++ {
				s := p.steps[i]
				found := false
				for j, h := range q.hops {
					from, to := h.src, h.dst
					if s.reverse {
						from, to = to, from
					}
					if used[j] || !slices.Equal(h.rels, s.rels) || (i > 1 && from != vars[i-1]) {
						continue
					}
					vars[i-1], vars[i], used[j], found = from, to, true, true
					break
				}
				require.True(t, found, "step %d (%v, reverse=%v) has no hop in the query", i, s.rels, s.reverse)
			}

			for i, s := range p.steps {
				v := vars[i]
				require.Equal(t, q.labels[v], s.label, "label of step %d (%s)", i, v)
				wantProps := ""
				if s.exposed {
					wantProps = "exposed: 1"
				}
				if s.id != "" {
					wantProps = "id: '" + s.id + "'"
				}
				require.Equal(t, wantProps, q.props[v], "inline properties of step %d (%s)", i, v)
				require.Equal(t, q.types[v], s.typ, "type filter of step %d (%s)", i, v)
			}
			want := [2]string{}
			if p.distinct != [2]int{} {
				want = [2]string{vars[p.distinct[0]], vars[p.distinct[1]]}
			}
			require.Equal(t, want, q.differ, "id <> filter")
		})
	}
}

// The reader is strict: a filter, clause or relationship shape it does not
// model is an error instead of passing unchecked.
func TestParseQuery(t *testing.T) {
	q, err := parseQuery("MATCH (a:Repo)<-[:X|Y]-(b {exposed: 1})-[r:Z]->(:Asset {id: 'internet'})\nWHERE a.type = 'x' AND a.id <> b.id\nRETURN a")
	require.NoError(t, err)
	require.Equal(t, []hop{{"b", "a", []string{"X", "Y"}}, {"b", "_1", []string{"Z"}}}, q.hops)
	require.Equal(t, map[string]string{"a": "Repo", "_1": "Asset"}, q.labels)
	require.Equal(t, map[string]string{"b": "exposed: 1", "_1": "id: 'internet'"}, q.props)
	require.Equal(t, map[string]string{"a": "x"}, q.types)
	require.Equal(t, [2]string{"a", "b"}, q.differ)

	for _, bad := range []string{
		"MATCH (a)-[:X]-(b)",
		"MATCH (a)<-[:X]->(b)",
		"MATCH (a)-[:X*1..3]->(b)",
		"MATCH (a)-[:X]->(b)\nWHERE b.score > 10",
		"OPTIONAL MATCH (a)-[:X]->(b)",
		"MATCH (a:Repo)-[:X]->(a:Asset)",
	} {
		_, err := parseQuery(bad)
		require.Error(t, err, bad)
	}
}
