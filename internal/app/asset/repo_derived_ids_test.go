package asset

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/migrations"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// derivedVersionsByIDs copies the view's select list. A change to the view
// that is not made here too would give a lookup by id a different risk_score
// or metadata than every other reader.
func TestDerivedVersionsByIDsMatchesTheViewColumns(t *testing.T) {
	b, err := migrations.FS.ReadFile("clickhouse/00005_asset_derivations.sql")
	require.NoError(t, err)
	const head = "CREATE VIEW asset_versions_with_derivations AS\n"
	view := string(b)
	start := strings.Index(view, head)
	require.GreaterOrEqual(t, start, 0)
	view = view[start+len(head):]
	columns := func(q string) string {
		end := strings.Index(q, "\nFROM assets AS a\n")
		require.Positive(t, end, q)
		return q[:end]
	}
	require.Equal(t, columns(view), columns(derivedVersionsByIDs))
}

// Each of the three id lists gets the whole id list, so the placeholder count
// and the argument count agree for one id and for many.
func TestSelectAssetsByIDsBindsEveryIDList(t *testing.T) {
	for _, ids := range [][]string{{"a"}, {"a", "b", "c"}} {
		placeholders, args := dbutil.CHIn(ids)
		q := fmt.Sprintf(selectAssetsByIDs, placeholders)
		bound := derivedIDArgs(args)
		require.Equal(t, strings.Count(q, "?"), len(bound))
		require.Equal(t, 3*len(ids), len(bound))
		require.NotContains(t, q, "with_derivations", "the view's join subqueries do not see the id predicate")
		require.NotContains(t, q, "%!", "every format verb is filled")
	}
}
