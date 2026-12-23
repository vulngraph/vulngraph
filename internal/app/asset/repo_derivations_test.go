package asset

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The pin and its count read rows this publish inserted on other pooled
// connections. On ClickHouse Cloud those can be other replicas, and without
// sequential consistency the count fails closed with "pinned 0 rows".
func TestPublishFindingRiskReadsOwnWrites(t *testing.T) {
	assert.Equal(t, " SETTINGS select_sequential_consistency=1", readOwnWrites)
	for name, query := range map[string]string{
		"pinFindingRisk":         pinFindingRisk,
		"pinnedFindingRiskCount": pinnedFindingRiskCount,
	} {
		assert.True(t, strings.HasSuffix(query, readOwnWrites), "%s must end with readOwnWrites", name)
		assert.Equal(t, 1, strings.Count(query, "SETTINGS"), "%s must carry exactly one SETTINGS clause", name)
	}
}
