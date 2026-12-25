//go:build integration

package finding

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// A finding on a resource in an admin-excluded region is last-known
// evidence: it does not open its check or count as a failing resource, while
// the same check on a resource in a region still read does.
func TestCHRepo_ExcludedScopeFindingsDoNotFail(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	suffix := time.Now().Format("150405.000000")
	check := "excl-check-" + suffix
	inGap, readRes := "excl-gap-"+suffix, "excl-read-"+suffix
	now := time.Now().Truncate(time.Second)
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE check_id = ?", check)
		_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id IN (?, ?)", inGap, readRes)
	})
	insertAsset := `INSERT INTO assets
		(id, name, type, provider, region, account_id, metadata, discovered_at, last_seen, synced_at)
		VALUES (?, ?, 'ec2_instance', 'aws', ?, 'acct', ?, ?, ?, ?)`
	require.NoError(t, ch.Exec(ctx, insertAsset, inGap, inGap, "ap-east-1", `{"prov_connector_id":"conn-1"}`, now, now, now))
	require.NoError(t, ch.Exec(ctx, insertAsset, readRes, readRes, "eu-west-1", `{"prov_connector_id":"conn-1"}`, now, now, now))
	require.NoError(t, repo.Upsert(ctx, []Finding{
		{ID: "excl-a-" + suffix, Source: "cspm", Type: "misconfiguration", Severity: SeverityHigh,
			Title: "t", ResourceType: "ec2_instance", ResourceID: inGap, CheckID: check, DetectedAt: now},
	}))
	excl := []ExcludedScope{{ConnectorID: "conn-1", Region: "ap-east-1"}}

	ids, err := repo.OpenCheckIDs(ctx, "", excl)
	require.NoError(t, err)
	require.NotContains(t, ids.Live, check, "a finding in an excluded region does not open its check")
	ids, err = repo.OpenCheckIDs(ctx, "", nil)
	require.NoError(t, err)
	require.Contains(t, ids.Live, check, "without the exclusion it does")

	require.NoError(t, repo.Upsert(ctx, []Finding{
		{ID: "excl-b-" + suffix, Source: "cspm", Type: "misconfiguration", Severity: SeverityHigh,
			Title: "t", ResourceType: "ec2_instance", ResourceID: readRes, CheckID: check, DetectedAt: now},
	}))
	sets, err := repo.OpenResourceSets(ctx, []string{check}, excl)
	require.NoError(t, err)
	require.Equal(t, []string{readRes}, sets[check].Resources, "only the read region's resource fails")
	_, byCheck, err := repo.OpenResourceCounts(ctx, []ControlCheck{{Control: "ctl-" + suffix, Check: check}}, excl)
	require.NoError(t, err)
	require.Equal(t, ResourceCount{Resources: 1}, byCheck[check])

	listed, err := repo.List(ctx, Filter{CheckID: check, LiveOnly: true, ExcludedScopes: excl})
	require.NoError(t, err)
	require.Len(t, listed, 1, "the drill-down lists what the rollup counts")
	require.Equal(t, readRes, listed[0].ResourceID)
	listed, err = repo.List(ctx, Filter{CheckID: check, LiveOnly: true})
	require.NoError(t, err)
	require.Len(t, listed, 2)
}
