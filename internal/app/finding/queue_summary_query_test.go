package finding

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQueueSummaryLookupUsesLatestNarrowRows(t *testing.T) {
	q := strings.ToLower(queueSummaryByIDs)
	require.NotContains(t, q, "final")
	for _, field := range []string{"type", "title", "check_id", "resolved_at"} {
		require.Contains(t, q, "argmax(f."+field+", f.synced_at)")
	}
	for _, field := range []string{"score_band", "must_fix_class"} {
		require.Contains(t, q, "argmax("+field+", enriched_at)")
	}
	for _, field := range []string{"description", "remediation", "tags", "resource_id"} {
		require.NotContains(t, q, field)
	}
	require.Equal(t, 2, strings.Count(q, "id in (%s)"))
}
