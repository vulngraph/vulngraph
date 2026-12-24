package finding

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Each selection is a HAVING clause on the one aggregation, and every clause
// binds what it compares; the order follows ByCount.
func TestRankQuery(t *testing.T) {
	q, args := rankQuery(RankSelect{Limit: 10})
	require.Contains(t, q, "HAVING 1\n")
	require.Contains(t, q, "ORDER BY max_score DESC, cnt DESC")
	require.Equal(t, []any{10}, args)

	q, args = rankQuery(RankSelect{KEV: true, MustFix: true, Band: "high", MinScore: 70, ByCount: true, Limit: 5})
	require.Contains(t, q, "HAVING 1 AND has_kev = 1 AND has_must_fix = 1 AND worst_band = ? AND max_score >= ?")
	require.Contains(t, q, "ORDER BY cnt DESC, max_score DESC")
	require.Equal(t, []any{"high", uint8(70), 5}, args)
	require.Equal(t, strings.Count(q, "?"), len(args))
	require.Contains(t, q, NotAlertOnlyCond)
}

func TestDecodeTopFinding(t *testing.T) {
	tf, err := decodeTopFinding([]any{"f1", "title", "CVE-1", uint8(90), uint8(1), "must_fix", "KEV · blast 3"})
	require.NoError(t, err)
	require.Equal(t, TopFinding{FindingID: "f1", Title: "title", CheckID: "CVE-1", Score: 90, KEV: true,
		MustFixClass: "must_fix", MustFixReason: "KEV · blast 3"}, tf)
	_, err = decodeTopFinding([]any{"f1"})
	require.Error(t, err)
	_, err = decodeTopFinding([]any{"f1", "title", "CVE-1", 90, uint8(1), "", ""})
	require.Error(t, err, "a field of the wrong type is an error, never a zero")
}
