//go:build integration

package asset

import (
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

func TestRetractExposureRemovesOnlyOlderExposureVersions(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	admin, err := db.NewCH(ctx, dsn, 1)
	require.NoError(t, err)
	defer admin.Close()
	database := fmt.Sprintf("test_exposure_retraction_%d", time.Now().UnixNano())
	require.NoError(t, admin.Exec(ctx, "CREATE DATABASE "+database))
	defer func() { require.NoError(t, admin.Exec(ctx, "DROP DATABASE "+database+" SYNC")) }()
	require.NoError(t, admin.Exec(ctx, "CREATE TABLE "+database+".graph_edges AS graph_edges"))
	require.NoError(t, admin.Exec(ctx, "CREATE TABLE "+database+".assets AS assets"))
	// Keep every version until the stale read; a delete needs merges running.
	require.NoError(t, admin.Exec(ctx, "SYSTEM STOP MERGES "+database+".graph_edges"))

	endpoint, err := url.Parse(dsn)
	require.NoError(t, err)
	endpoint.Path = "/" + database
	ch, err := db.NewCH(ctx, endpoint.String(), 1)
	require.NoError(t, err)
	defer ch.Close()
	repo := NewCHRepo(ch)

	sweep := time.Now().Truncate(time.Second).Add(500 * time.Millisecond)
	insert := func(src, dst, edgeType string, at time.Time) {
		t.Helper()
		require.NoError(t, ch.Exec(ctx, `INSERT INTO graph_edges
			(src_id,src_type,dst_id,dst_type,edge_type,properties,synced_at)
			VALUES (?, 'lambda_function', ?, 'internet', ?, ?, fromUnixTimestamp64Nano(toInt64(?)))`,
			src, dst, edgeType, `{"public_access":"confirmed"}`, at.UnixNano()))
	}
	before, after := sweep.Add(-time.Nanosecond), sweep.Add(time.Nanosecond)
	insert("withdrawn", "internet", "exposed_to_internet", before)
	insert("withdrawn", "internet", "exposed_to_internet", before.Add(-time.Hour))
	insert("withdrawn", "vpc-1", "in_vpc", before)
	// A partial sweep exposed this asset again from newer evidence.
	insert("reexposed", "internet", "exposed_to_internet", before)
	insert("reexposed", "internet", "exposed_to_internet", after)
	insert("untouched", "internet", "exposed_to_internet", before)
	insert("aged-out", "internet", "exposed_to_internet", sweep.Add(-50*time.Hour))
	insert("fresh-only", "internet", "exposed_to_internet", after)
	insert("at-cutoff", "internet", "exposed_to_internet", sweep)

	stale, err := repo.StaleExposureSources(ctx, sweep, []string{"withdrawn", "reexposed", "untouched", "aged-out", "fresh-only", "at-cutoff", "never-public"})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"withdrawn", "reexposed", "untouched"}, stale)

	require.NoError(t, admin.Exec(ctx, "SYSTEM START MERGES "+database+".graph_edges"))
	require.NoError(t, repo.RetractExposure(ctx, []string{"withdrawn", "reexposed", "at-cutoff"}, sweep))

	type row struct {
		src, dst string
		// newer reports a surviving version written after the sweep began.
		newer uint64
	}
	var got []row
	require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.src, &r.dst, &r.newer); err != nil {
				return err
			}
			got = append(got, r)
		}
		return rows.Err()
	}, "SELECT src_id, dst_id, toUInt64(max(synced_at) > fromUnixTimestamp64Nano(toInt64(?))) FROM graph_edges GROUP BY src_id, dst_id ORDER BY src_id, dst_id", sweep.UnixNano()))
	require.Equal(t, []row{
		{"aged-out", "internet", 0},
		{"at-cutoff", "internet", 0},
		{"fresh-only", "internet", 1},
		{"reexposed", "internet", 1},
		{"untouched", "internet", 0},
		{"withdrawn", "vpc-1", 0},
	}, got)

	exposed, err := repo.IsExposedEdge(ctx, "withdrawn")
	require.NoError(t, err)
	require.False(t, exposed)
	exposed, err = repo.IsExposedEdge(ctx, "reexposed")
	require.NoError(t, err)
	require.True(t, exposed)

	tooMany := make([]string, ExposureRetractionLimit+1)
	require.ErrorContains(t, repo.RetractExposure(ctx, tooMany, sweep), "batch exceeds")
}
