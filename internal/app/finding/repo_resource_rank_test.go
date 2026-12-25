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

// A DynamoDB view's Riskiest order listed an unscored table above three scored
// ones: the ranking was the estate-wide top 2000 of every kind, which held
// none of them. A type scope ranks within the asset types the view selects,
// bound before the HAVING args.
func TestRankQuery_TypeScope(t *testing.T) {
	q, args := rankQuery(RankSelect{Limit: 10})
	require.NotContains(t, q, "FROM assets", "unscoped, the ranking reads no inventory")

	q, args = rankQuery(RankSelect{TypesIn: []string{"dynamodb_table"}, MinScore: 10, Limit: 10})
	require.Contains(t, q, "AND resource_id IN (SELECT id FROM assets WHERE type IN (?))")
	require.Equal(t, []any{"dynamodb_table", uint8(10), 10}, args)
	require.Equal(t, strings.Count(q, "?"), len(args))

	q, args = rankQuery(RankSelect{TypesNotIn: []string{"package", "iam_role"}, Limit: 3})
	require.Contains(t, q, "AND resource_id IN (SELECT id FROM assets WHERE type NOT IN (?, ?))")
	require.Equal(t, []any{"package", "iam_role", 3}, args)
	require.NotContains(t, q, "FINAL")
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
