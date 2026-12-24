package reason

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// The rationale names the owner the finding page shows: a resource without an
// owner tag whose finding resolved to a CODEOWNERS team is not "owner unknown".
func TestOwnerPart_NamesTheResolvedOwner(t *testing.T) {
	tests := []struct {
		name string
		p    respond.Provenance
		want string
	}{
		{"resource tag", respond.Provenance{Owner: "payments"}, "owner=" + fence("payments")},
		{"resolved from CODEOWNERS",
			respond.Provenance{Routed: respond.RoutedOwner{Team: "payments-team", Source: "codeowners", Confidence: "low"}},
			"owner=" + fence("payments-team") + " (resolved from codeowners, low confidence)"},
		{"resolved to nobody", respond.Provenance{Routed: respond.RoutedOwner{Source: "none"}}, "owner=none (owner resolution ran and found no owner)"},
		{"not resolved yet", respond.Provenance{}, "owner=unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, ownerPart(tc.p))
		})
	}
}

func TestProvenanceLine_CarriesTheResolvedOwner(t *testing.T) {
	p := respond.Provenance{Connector: "aws", Routed: respond.RoutedOwner{Team: "payments-team", Source: "codeowners", Confidence: "low"}}
	line := provenanceLine(p)
	require.Contains(t, line, "resolved from codeowners")
	require.NotContains(t, line, "owner=unknown")
}

// An IaC finding is framed as a declaration: its attributes are declared in
// code, never observed exposure. Other sources get no such frame.
func TestBuildPrompt_IaCFindingIsDeclaredInCode(t *testing.T) {
	iac := buildPrompt(respond.ContextPack{Finding: finding.Finding{ID: "f", Source: finding.SourceIaC, CheckID: "aws-alb-internet-facing"}})
	require.Contains(t, iac, "Declared in code:")
	require.Equal(t, 1, strings.Count(iac, "Declared in code:"))
	live := buildPrompt(respond.ContextPack{Finding: finding.Finding{ID: "f", Source: "cspm", CheckID: "aws-alb-internet-facing"}})
	require.NotContains(t, live, "Declared in code:")
}

// The system prompt tells the model to describe evidence, not to quote field
// names or restate the notes that define them.
func TestSystemPrompt_ForbidsParrotingFieldSemantics(t *testing.T) {
	require.Contains(t, systemPrompt, "Never quote the context's field names or flag values")
	require.Contains(t, systemPrompt, "never restate the notes that explain what a field means")
}
