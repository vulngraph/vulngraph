package explore

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A query that cannot run as raw Cypher says why it was not probed, so an
// inventory-backed or Go-walk query is not read as one that only lacks params.
func TestNotProbedReason(t *testing.T) {
	assert.Equal(t, NotProbedInventory, notProbedReason(NamedQueryEntry{Inventory: true}))
	assert.Equal(t, NotProbedGoWalk, notProbedReason(NamedQueryEntry{GoWalk: true, Params: []string{"id"}}))
	assert.Equal(t, NotProbedParams, notProbedReason(NamedQueryEntry{Params: []string{"id"}}))
	assert.Empty(t, notProbedReason(NamedQueryEntry{Query: "MATCH (n) RETURN n"}))
}
