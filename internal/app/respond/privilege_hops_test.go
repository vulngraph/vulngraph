package respond

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// "Can assume N roles" counts distinct roles over every privilege edge: a
// duplicate edge is listed once, and a list cut at its cap says so.
func TestPrivilegeHops_CountsDistinctRoles(t *testing.T) {
	edges := []asset.Edge{
		{SrcID: "wl", DstID: "r1", EdgeType: "can_assume"},
		{SrcID: "wl", DstID: "r1", EdgeType: "can_assume"},
		{SrcID: "wl", DstID: "r2", EdgeType: "can_assume"},
		{SrcID: "r2", DstID: "r1", EdgeType: "can_assume"},
		{SrcID: "wl", DstID: "bucket", EdgeType: "accesses"},
	}
	hops, roles, truncated := privilegeHops(edges)
	assert.Equal(t, []string{"wl -> r1", "wl -> r2", "r2 -> r1"}, hops)
	assert.Equal(t, 2, roles)
	assert.False(t, truncated)

	var many []asset.Edge
	for i := range maxPathHops + 3 {
		many = append(many, asset.Edge{SrcID: "wl", DstID: fmt.Sprintf("r%d", i), EdgeType: "can_assume"})
	}
	hops, roles, truncated = privilegeHops(many)
	assert.Len(t, hops, maxPathHops)
	assert.Equal(t, maxPathHops+3, roles, "the count covers every edge, not the capped list")
	assert.True(t, truncated)
}
