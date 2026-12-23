package findingctx

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

func TestReconcileBlast(t *testing.T) {
	unwalked := respond.BlastSummary{UnmeasuredReason: "the graph does not walk package"}
	cases := []struct {
		name      string
		recorded  Reasoning
		live      respond.BlastSummary
		wantKnown bool
	}{
		{"recorded zero, live reaches assets", Reasoning{BlastRadiusKnown: true}, respond.BlastSummary{Known: true, Count: 4}, false},
		{"recorded zero, live unwalkable", Reasoning{BlastRadiusKnown: true}, unwalked, false},
		{"recorded zero, live zero", Reasoning{BlastRadiusKnown: true}, respond.BlastSummary{Known: true}, true},
		{"recorded zero, live walk failed", Reasoning{BlastRadiusKnown: true}, respond.BlastSummary{}, true},
		{"recorded count stands", Reasoning{BlastRadiusKnown: true, BlastRadius: 3}, unwalked, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := c.recorded
			reconcileBlast(&r, c.live)
			assert.Equal(t, c.wantKnown, r.BlastRadiusKnown)
		})
	}
}

func TestNarrative_UnwalkableBlastSaysWhy(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{ResourceType: "package"},
		Blast:   respond.BlastSummary{UnmeasuredReason: "the graph does not walk package"},
	}
	got := buildNarrative(pack)
	assert.Contains(t, got, "The blast radius is unmeasured: the graph does not walk package.")
	assert.NotContains(t, got, "no reachable assets")
}
