package mcp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An integer argument is an integer: 2.5 was truncated to 2, so list_findings
// returned two rows for a limit nobody asked for. Every tool's limit goes
// through optionalInt (limitArg and the forwarded query arguments call it).
func TestOptionalInt_RefusesNonIntegers(t *testing.T) {
	for name, v := range map[string]any{
		"fractional":   2.5,
		"tiny":         1e-9,
		"out of range": 1e300,
		"string":       "5",
		"bool":         true,
	} {
		_, err := optionalInt(map[string]any{"limit": v}, "limit")
		require.ErrorIsf(t, err, errInvalidParams, "%s", name)
	}
	for v, want := range map[any]int{float64(5): 5, float64(-3): -3, 7: 7} {
		got, err := optionalInt(map[string]any{"limit": v}, "limit")
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	got, err := optionalInt(map[string]any{}, "limit")
	require.NoError(t, err)
	assert.Zero(t, got, "absent is 0")

	_, err = limitArg(map[string]any{"limit": 2.5}, 50, 200)
	require.ErrorIs(t, err, errInvalidParams)
}
