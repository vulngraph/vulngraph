package reason

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/respond"
)

func TestBlastLine(t *testing.T) {
	cases := []struct {
		name    string
		bl      respond.BlastSummary
		has     []string
		hasNots []string
	}{
		{"measured", respond.BlastSummary{Known: true, Count: 3}, []string{"3 reachable asset(s)"}, []string{"unmeasured"}},
		{"measured zero", respond.BlastSummary{Known: true}, []string{"0 reachable asset(s)"}, nil},
		{"failed walk", respond.BlastSummary{}, []string{"unknown (lookup failed", "NOT an empty"}, []string{"0 reachable asset(s)"}},
		{"unwalkable", respond.BlastSummary{UnmeasuredReason: "the graph does not walk package"},
			[]string{"unmeasured", "the graph does not walk package", "do not describe it as 0 reachable assets"}, []string{"lookup failed"}},
		{"lower bound", respond.BlastSummary{Known: true, Count: 1, LowerBound: "assume grants are not modelled"},
			[]string{"at least 1 reachable asset(s)", "a lower bound, not a small blast radius", "assume grants are not modelled"}, []string{"- Blast radius: 1 reachable"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := blastLine(c.bl)
			for _, s := range c.has {
				assert.Contains(t, got, s)
			}
			for _, s := range c.hasNots {
				assert.NotContains(t, got, s)
			}
		})
	}
}
