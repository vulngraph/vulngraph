//go:build integration

package asset

import (
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// The sweep marker and the row write time round-trip through ClickHouse: the
// newest marker of a rule wins, rules do not mix, an asset's newest write time
// is read back, and an absent asset reads as the zero time.
func TestSweepMarkerAndWriteTimeRoundTrip(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	admin, err := db.NewCH(ctx, dsn, 1)
	require.NoError(t, err)
	defer admin.Close()
	database := fmt.Sprintf("test_sweep_marker_%d", time.Now().UnixNano())
	require.NoError(t, admin.Exec(ctx, "CREATE DATABASE "+database))
	defer func() { require.NoError(t, admin.Exec(ctx, "DROP DATABASE "+database+" SYNC")) }()
	require.NoError(t, admin.Exec(ctx, "CREATE TABLE "+database+".correlate_sweeps AS correlate_sweeps"))
	require.NoError(t, admin.Exec(ctx, "CREATE TABLE "+database+".assets AS assets"))

	endpoint, err := url.Parse(dsn)
	require.NoError(t, err)
	endpoint.Path = "/" + database
	ch, err := db.NewCH(ctx, endpoint.String(), 1)
	require.NoError(t, err)
	defer ch.Close()
	repo := NewCHRepo(ch)

	none, err := repo.LatestSweep(ctx, ExposureReachabilityRule)
	require.NoError(t, err)
	require.True(t, none.CompletedAt.IsZero(), "no marker on record reads as the zero sweep")

	first := time.Now().Add(-2 * time.Hour).Truncate(time.Millisecond)
	second := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	require.NoError(t, repo.RecordSweep(ctx, ExposureReachabilityRule, first))
	time.Sleep(10 * time.Millisecond)
	require.NoError(t, repo.RecordSweep(ctx, ExposureReachabilityRule, second))
	require.NoError(t, repo.RecordSweep(ctx, "other_rule", first.Add(-time.Hour)))

	got, err := repo.LatestSweep(ctx, ExposureReachabilityRule)
	require.NoError(t, err)
	require.WithinDuration(t, second, got.ViewVersion, time.Millisecond, "the newest marker wins")
	require.WithinDuration(t, time.Now(), got.CompletedAt, time.Minute)

	require.NoError(t, ch.Exec(ctx, `INSERT INTO assets (id,name,type,provider,region,account_id,endpoint,public_ip,private_ip,domain,
		tags,metadata,risk_score,discovered_at,first_discovered_at,last_seen,synced_at) VALUES
		('lb-1','lb','load_balancer','aws','r','a','','','','',map(),'{}',0,now(),now(),now() - INTERVAL 1 HOUR,?)`,
		time.Now().Add(-30*time.Minute)))
	written, err := repo.AssetWrittenAt(ctx, "lb-1")
	require.NoError(t, err)
	require.WithinDuration(t, time.Now().Add(-30*time.Minute), written, time.Minute,
		"the write time, not the collector's older last_seen")
	missing, err := repo.AssetWrittenAt(ctx, "absent")
	require.NoError(t, err)
	require.True(t, missing.IsZero())

	// First-seen is the earliest observation over every stored version, and a
	// version with no first_discovered_at (the epoch) is no observation.
	require.NoError(t, ch.Exec(ctx, `INSERT INTO assets (id,name,type,provider,region,account_id,endpoint,public_ip,private_ip,domain,
		tags,metadata,risk_score,discovered_at,first_discovered_at,last_seen,synced_at) VALUES
		('lb-1','lb','load_balancer','aws','r','a','','','','',map(),'{}',0,now(),toDateTime(0),now(),now())`))
	firstSeen, err := repo.AssetFirstSeen(ctx, "lb-1")
	require.NoError(t, err)
	require.WithinDuration(t, time.Now(), firstSeen, 2*time.Minute)
	require.NoError(t, ch.Exec(ctx, `INSERT INTO assets (id,name,type,provider,region,account_id,endpoint,public_ip,private_ip,domain,
		tags,metadata,risk_score,discovered_at,first_discovered_at,last_seen,synced_at) VALUES
		('lb-1','lb','load_balancer','aws','r','a','','','','',map(),'{}',0,now(),now() - INTERVAL 3 DAY,now(),now())`))
	firstSeen, err = repo.AssetFirstSeen(ctx, "lb-1")
	require.NoError(t, err)
	require.WithinDuration(t, time.Now().Add(-72*time.Hour), firstSeen, 2*time.Minute, "the earliest observation on record")
	absentFirst, err := repo.AssetFirstSeen(ctx, "absent")
	require.NoError(t, err)
	require.True(t, absentFirst.IsZero(), "no row is no observation")
}
