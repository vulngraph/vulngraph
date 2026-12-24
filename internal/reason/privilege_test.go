package reason

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// An identity's privilege is stated only when CIEM graded it: an ungraded
// identity says unknown, never nothing (which a model reads as "the graph
// shows it is not privileged"), and a non-identity gets no line at all.
func TestBuildPrompt_PrivilegeTier(t *testing.T) {
	pack := func(tier string) respond.ContextPack {
		return respond.ContextPack{
			Finding:       finding.Finding{ID: "f", ResourceType: "iam_role", ResourceID: "arn:aws:iam::123456789012:role/app"},
			Exposure:      respond.ExposureFlags{PeersKnown: true, EdgeKnown: true},
			PrivilegeTier: tier,
		}
	}
	unknown := buildPrompt(pack(respond.PrivilegeUnknown))
	require.Contains(t, unknown, "- Privilege: unknown")
	require.Contains(t, unknown, "NOT evidence the identity is unprivileged")

	standard := buildPrompt(pack("standard"))
	require.Contains(t, standard, "- Privilege: tier=standard")
	require.NotContains(t, standard, "Privilege: unknown")

	require.Contains(t, buildPrompt(pack("admin")), "- Privilege: tier=admin")
	require.NotContains(t, buildPrompt(pack("")), "- Privilege:")
}

// The system prompt never lists "privileged" among the exposure flags: the
// flag the prompt carries is a privilege-escalation finding, whose absence is
// not a privilege tier.
func TestSystemPrompt_PrivilegeNeedsAStatedTier(t *testing.T) {
	require.NotContains(t, systemPrompt, "(internet-facing, privileged)")
	require.Contains(t, systemPrompt, "Only tier=standard means the identity is not privileged")
	for _, line := range strings.Split(systemPrompt, "\n") {
		if strings.Contains(line, "not privileged") {
			require.Contains(t, line, "standard", "every mention of \"not privileged\" names the tier that supports it: %q", line)
		}
	}
}
