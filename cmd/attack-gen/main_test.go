package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The committed page must be what the generator writes, so the mapping and the
// page cannot drift apart. Regenerate with `go run ./cmd/attack-gen`.
func TestAttackCoveragePageIsCurrent(t *testing.T) {
	want, err := render()
	require.NoError(t, err)
	got, err := os.ReadFile("../../docs/attack-coverage.md")
	require.NoError(t, err)
	assert.Equal(t, want, string(got), "docs/attack-coverage.md is stale: run `go run ./cmd/attack-gen`")
}
