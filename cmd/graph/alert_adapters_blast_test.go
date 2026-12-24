package main

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// The decision alert never shows a floor as a bare count.
func TestDecisionBlastText(t *testing.T) {
	require.Equal(t, "unmeasured", decisionBlastText(respond.Decision{BlastRadius: 3}))
	require.Equal(t, "3 assets", decisionBlastText(respond.Decision{BlastRadius: 3, BlastRadiusKnown: true}))
	require.Equal(t, "at least 1 assets (a lower bound)",
		decisionBlastText(respond.Decision{BlastRadius: 1, BlastRadiusKnown: true, BlastRadiusLowerBound: true}))
}
