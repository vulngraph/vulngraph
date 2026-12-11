package graphstore

import (
	"os"
	"sort"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/testutil/graphparity"
)

// generatedPerWorld is how many generated queries each world runs:
// $GRAPH_PARITY_QUERIES overrides it, and -short cuts it.
func generatedPerWorld(t *testing.T, world string) int {
	if v, err := strconv.Atoi(os.Getenv("GRAPH_PARITY_QUERIES")); err == nil && v > 0 {
		return v
	}
	switch {
	case testing.Short():
		return 300
	case world == "large":
		return 600
	}
	return 1500
}

// TestEngineParity_Generated runs seeded, schema-aware random queries on both
// engines over every world. A divergence matching a parityGaps entry is a
// known gap (TestEngineParity_Quarantine pins it); any other is shrunk to a
// minimal query of the same kind and fails.
func TestEngineParity_Generated(t *testing.T) {
	for _, w := range parityWorlds(t) {
		t.Run(w.name, func(t *testing.T) {
			s := &paritySuite{t: t, name: "generated/" + w.name}
			c := comparator{graph: w.graph, stats: &s.stats}
			gen := graphparity.NewGenerator(uint64(len(w.name))*7919+1, w.values)
			n := generatedPerWorld(t, w.name)
			minimal := map[string]*parityDiff{}
			known := map[string]int{}
			for range n {
				q := gen.Next()
				_, err := cypher.Parse(q.Text)
				require.NoError(t, err, "a generated query must parse: %s", q.Text)
				d := compareGenerated(c, w, q)
				if d == nil {
					continue
				}
				if g := knownGap(w, q.Text, q.Params, d); g != nil {
					known[g.name]++
					continue
				}
				m, md := shrinkDivergence(w, q, d)
				if g := knownGap(w, m.Text, m.Params, md); g != nil {
					known[g.name]++
					continue
				}
				if _, seen := minimal[m.Text]; !seen {
					minimal[m.Text] = md
					s.fail("minimal of: "+q.Text, m.Text, m.Params, md)
				}
			}
			s.log()
			keys := make([]string, 0, len(known))
			for k := range known {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				t.Logf("known gap (%d hits): %s", known[k], k)
			}
		})
	}
}

// compareGenerated runs q on the lane it needs: with parameters, the trusted
// lane that binds them; otherwise the caller-supplied Cypher lane.
func compareGenerated(c comparator, w *parityWorld, q graphparity.Query) *parityDiff {
	untrusted := q.Params == nil
	return c.compare(q.Text, engineRunner(w.engs[0], q.Params, untrusted), engineRunner(w.engs[1], q.Params, untrusted))
}

// shrinkDivergence reduces q while a divergence of the same kind persists.
func shrinkDivergence(w *parityWorld, q graphparity.Query, d *parityDiff) (graphparity.Query, *parityDiff) {
	c := comparator{graph: w.graph}
	for changed := true; changed; {
		changed = false
		for _, cand := range graphparity.Shrink(q) {
			if cd := compareGenerated(c, w, cand); cd != nil && cd.kind == d.kind {
				q, d, changed = cand, cd, true
				break
			}
		}
	}
	return q, d
}
