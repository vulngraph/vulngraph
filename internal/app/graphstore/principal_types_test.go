package graphstore

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/correlate"
)

// The engine's blast floor reads a declared identity the retained adjacency
// does not hold as one the inventory lacks (blastAdjacency.missingExecRoles).
// That holds only while every principal an executes_as edge can reach is
// always kept, never excluded, and on a loaded label: a new principal type
// that fails any of these would make the engine floor what ClickHouse calls
// exact.
func TestPrincipalTypesAreAlwaysLoaded(t *testing.T) {
	for _, typ := range correlate.PrincipalTypes {
		assert.True(t, alwaysKeepTypes[typ], "%s is not in alwaysKeepTypes", typ)
		assert.False(t, neverKeepTypes[typ], "%s is in neverKeepTypes", typ)
		_, loaded := nodeUnwindQ[NodeLabelFor(typ)]
		assert.True(t, loaded, "%s has no loaded label (%s)", typ, NodeLabelFor(typ))
	}
}
