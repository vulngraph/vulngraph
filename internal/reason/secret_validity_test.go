package reason

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// The reasoner is told GitHub's validity verdict on a leaked secret and the
// must-fix class shown beside its plan, so an inactive key gets a "confirm
// revoked, then purge from history" plan, never "a live credential until it
// is revoked". No verdict is unknown, never revoked.
func TestBuildPrompt_StatesSecretValidityAndMustFix(t *testing.T) {
	secret := func(validity string) respond.ContextPack {
		f := finding.Finding{
			Source: "ghas_secrets", Type: "secret", Title: "Tailscale API key", ResourceID: "org/repo",
			MustFixClass:  "contained",
			MustFixReason: "GitHub's validity check reports it inactive (revoked or expired), so it no longer works",
		}
		if validity != "" {
			f.Metadata = map[string]string{finding.SecretValidityKey: validity}
		}
		return respond.ContextPack{Finding: f}
	}

	inactive := buildPrompt(secret(finding.SecretValidityInactive))
	require.Contains(t, inactive, "Secret validity: inactive")
	require.Contains(t, inactive, "confirm at the provider that it is revoked")
	require.Contains(t, inactive, "purge it from the repository history")
	require.Contains(t, inactive, "Must-fix class: contained")
	require.True(t, canaryIsFenced(inactive, "it no longer works"), "the must-fix reason is fenced")

	active := buildPrompt(secret(finding.SecretValidityActive))
	require.Contains(t, active, "Secret validity: active")
	require.Contains(t, active, "live credential")

	for _, v := range []string{"", finding.SecretValidityUnknown} {
		p := buildPrompt(secret(v))
		require.Contains(t, p, "Secret validity: unknown")
		require.Contains(t, p, "NOT evidence it is revoked")
	}

	other := buildPrompt(respond.ContextPack{Finding: finding.Finding{Source: "cspm", Title: "public bucket"}})
	require.NotContains(t, other, "Secret validity")
	require.NotContains(t, other, "Must-fix class", "an unclassified finding gets no must-fix line")
}
