package findingctx

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

func TestReconcileBlast(t *testing.T) {
	unwalked := respond.BlastSummary{UnmeasuredReason: "the graph does not walk package"}
	cases := []struct {
		name       string
		recorded   Reasoning
		live       respond.BlastSummary
		wantKnown  bool
		wantReason string
	}{
		{"recorded zero, live reaches assets", Reasoning{BlastRadiusKnown: true}, respond.BlastSummary{Known: true, Count: 4}, false, "the live blast walk reaches assets the decision did not"},
		{"recorded zero, live unwalkable", Reasoning{BlastRadiusKnown: true}, unwalked, false, "the graph does not walk package"},
		{"recorded zero, live zero", Reasoning{BlastRadiusKnown: true}, respond.BlastSummary{Known: true}, true, ""},
		// A failed live walk cannot vouch for a recorded zero.
		{"recorded zero, live walk failed", Reasoning{BlastRadiusKnown: true}, respond.BlastSummary{}, false, "blast walk failed"},
		{"recorded count stands", Reasoning{BlastRadiusKnown: true, BlastRadius: 3}, unwalked, true, ""},
		{"recorded count stands beside a failed walk", Reasoning{BlastRadiusKnown: true, BlastRadius: 3}, respond.BlastSummary{}, true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := c.recorded
			reconcileBlast(&r, c.live)
			assert.Equal(t, c.wantKnown, r.BlastRadiusKnown)
			assert.Equal(t, c.wantReason, r.BlastRadiusUnmeasuredReason)
		})
	}
}

// A recorded radius of a resource whose live walk is a floor is a floor too,
// and the narrative says "at least" with what the walk misses.
func TestBlast_LowerBoundIsQualified(t *testing.T) {
	live := respond.BlastSummary{Known: true, Count: 1, LowerBound: "assume grants are not modelled"}
	r := Reasoning{BlastRadiusKnown: true, BlastRadius: 1}
	reconcileBlast(&r, live)
	assert.True(t, r.BlastRadiusKnown)
	assert.Equal(t, live.LowerBound, r.BlastRadiusLowerBoundReason)

	full := Reasoning{BlastRadiusKnown: true, BlastRadius: 1}
	reconcileBlast(&full, respond.BlastSummary{Known: true, Count: 1})
	assert.Empty(t, full.BlastRadiusLowerBoundReason)

	got := buildNarrative(respond.ContextPack{Finding: finding.Finding{ResourceType: "iam_role"}, Blast: live})
	assert.Contains(t, got, "could reach at least 1 other asset")
	assert.Contains(t, got, "That is a lower bound: assume grants are not modelled.")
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

// The risk story says "unmeasured" once: the reason carried from the real
// unwalkable error must not repeat the verdict the narrative already states.
func TestNarrative_UnwalkableBlastSaysUnmeasuredOnce(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{ResourceType: "package"},
		Blast:   respond.BlastSummary{UnmeasuredReason: asset.BlastUnwalkableReason(asset.BlastUnwalkable("package", ""))},
	}
	got := buildNarrative(pack)
	assert.Contains(t, got, "The blast radius is unmeasured: a package has no blast radius of its own; its reach is that of the workloads running it.")
	assert.Equal(t, 1, strings.Count(got, "unmeasured"), got)
}
