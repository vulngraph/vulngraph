package graphstore

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Go-walk named queries document a shape their text does not run: as raw
// Cypher it seeds only Asset, so a role's or repository's walk would answer
// empty, read as "touches nothing". They are never offered to agents as
// Cypher to run, and they are exactly what runBlastRadiusNamedQuery handles.
func TestAgentExamples_LeaveOutGoWalks(t *testing.T) {
	var walks []string
	for _, q := range NamedQueries {
		if q.GoWalk {
			walks = append(walks, q.Name)
		}
	}
	require.ElementsMatch(t, []string{"blast_radius", "full_blast_radius_3hop"}, walks)
	for _, name := range walks {
		handled, _, _, _, _ := (&Service{}).runBlastRadiusNamedQuery(t.Context(), name, map[string]string{"id": "x'"})
		assert.True(t, handled, "%s is a Go walk RunNamedQuery dispatches", name)
	}

	ids := map[string]bool{}
	for _, ex := range AgentExamples() {
		ids[ex.ID] = true
	}
	for _, q := range NamedQueries {
		assert.Equal(t, !q.GoWalk && !q.Inventory, ids[q.Name], "%s offered to agents", q.Name)
	}
}
