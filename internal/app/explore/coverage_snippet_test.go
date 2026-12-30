package explore

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCoverageOpaqueReferenceWarning(t *testing.T) {
	w := PrunedCoverage(context.Background(), docdbInventory{}, &noneLoaded{},
		CoverageTypes("MATCH (r:Asset) RETURN r.type"), assetsPageCount)
	require.Contains(t, strings.Join(w, " "), "the query references the asset type")
	require.NotContains(t, strings.Join(w, " "), "query filters the asset type")
}

func TestCoverageOpaqueSnippetKeepsOriginalComparison(t *testing.T) {
	q := "MATCH (n:Asset) WHERE n.type IS NULL OR n.type = '' OR n.account_id = '' RETURN n"
	f := CoverageTypes(q)
	require.Len(t, f.Opaque, 1)
	require.Contains(t, f.Opaque[0], "n.type IS NULL OR n.type = ''")
	require.NotContains(t, f.Opaque[0], "OR OR")
	require.Contains(t, q, f.Opaque[0], "opaque warning snippet must be a verbatim substring of the original query")
}
