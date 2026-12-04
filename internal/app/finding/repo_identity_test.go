package finding

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLastPerIdentityKeepsTheLastRowOfEachFinding(t *testing.T) {
	row := func(source, id, resource string) Finding {
		return Finding{Source: source, ID: id, ResourceID: resource}
	}
	unique := []Finding{row("cspm", "a", "r1"), row("cspm", "b", "r2"), row("osv", "a", "r3")}
	require.Equal(t, unique, lastPerIdentity(t.Context(), unique), "the same id under another source is another finding")

	got := lastPerIdentity(t.Context(), []Finding{
		row("cspm", "a", "first"), row("cspm", "b", "only"), row("osv", "a", "other-source"), row("cspm", "a", "last"),
	})
	require.Equal(t, []Finding{row("cspm", "b", "only"), row("osv", "a", "other-source"), row("cspm", "a", "last")}, got)
}
