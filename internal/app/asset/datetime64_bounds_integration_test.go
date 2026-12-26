//go:build integration

package asset

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// ClickHouse 26.3 to 26.8.36.2 (upstream issue 127270) skips a part from
// `synced_at < bound` when the part's synced_at lies in the second before a
// whole-second bound of another type than DateTime64, and from `synced_at >
// bound` in the second after it. Each version below sits half a second from a
// whole-second cutoff, in a part of its own, so on an
// affected server a bound that is not a DateTime64(9) would prune exactly the
// rows these reads must find.
func TestDateTime64BoundsKeepTheBoundarySecond(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	admin, err := db.NewCH(ctx, dsn, 1)
	require.NoError(t, err)
	defer admin.Close()
	database := fmt.Sprintf("test_datetime64_bounds_%d", time.Now().UnixNano())
	require.NoError(t, admin.Exec(ctx, "CREATE DATABASE "+database))
	defer func() { require.NoError(t, admin.Exec(ctx, "DROP DATABASE "+database+" SYNC")) }()
	require.NoError(t, admin.Exec(ctx, "CREATE TABLE "+database+".graph_edges AS graph_edges"))
	// No merge may join two versions into one part, but the deletes'
	// mutations must still run, so merges are made impossible, not stopped.
	require.NoError(t, admin.Exec(ctx, "ALTER TABLE "+database+".graph_edges MODIFY SETTING max_bytes_to_merge_at_max_space_in_pool = 1"))

	endpoint, err := url.Parse(dsn)
	require.NoError(t, err)
	endpoint.Path = "/" + database
	ch, err := db.NewCH(ctx, endpoint.String(), 1)
	require.NoError(t, err)
	defer ch.Close()
	repo := NewCHRepo(ch)

	var version string
	require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
		if rows.Next() {
			return rows.Scan(&version)
		}
		return rows.Err()
	}, "SELECT version()"))
	t.Logf("ClickHouse %s", version)

	cutoff := time.Now().Truncate(time.Second).Add(-time.Hour)
	before, after := cutoff.Add(-500*time.Millisecond), cutoff.Add(500*time.Millisecond)
	insert := func(src, edgeType string, at time.Time) {
		t.Helper()
		require.NoError(t, ch.Exec(ctx, `INSERT INTO graph_edges
			(src_id,src_type,dst_id,dst_type,edge_type,properties,synced_at)
			VALUES (?, 'lambda_function', 'internet', 'internet', ?, '{"public_access":"confirmed"}', fromUnixTimestamp64Nano(toInt64(?)))`,
			src, edgeType, at.UnixNano()))
	}
	srcs := func(query string, args ...any) []string {
		t.Helper()
		var out []string
		require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
			for rows.Next() {
				var s string
				if err := rows.Scan(&s); err != nil {
					return err
				}
				out = append(out, s)
			}
			return rows.Err()
		}, query, args...))
		return out
	}

	// The freshness cutoff is now() minus the window; with now() pinned
	// 48 hours after cutoff, the edge stamped half a second after it is fresh.
	require.Equal(t, 1, strings.Count(graphschema.EdgeFreshnessCond, "now()"))
	insert("fresh-by-half-a-second", "runs_in", after)
	insert("stale-by-half-a-second", "runs_in", before)
	pinned := strings.Replace(graphschema.EdgeFreshnessCond, "now()", "toDateTime(?)", 1)
	freshAt := cutoff.Add(graphschema.EdgeFreshnessWindow).Unix()
	require.Equal(t, []string{"fresh-by-half-a-second"},
		srcs("SELECT src_id FROM graph_edges WHERE edge_type = 'runs_in' AND "+pinned, freshAt))
	// On an affected server the old shape, a whole-second DateTime cutoff,
	// loses that edge: this proves the fixture reaches the pruning at all.
	affected := chPrunesDateTime64Boundary(t, version)
	old := srcs("SELECT src_id FROM graph_edges WHERE edge_type = 'runs_in' AND synced_at > toDateTime(?) - INTERVAL 48 HOUR", freshAt)
	if affected {
		require.Empty(t, old, "ClickHouse %s is in the affected range, but a DateTime cutoff kept the boundary-second part", version)
	}

	// The exposure withdrawal reads and deletes versions older than the sweep.
	insert("withdrawn", "exposed_to_internet", before)
	insert("withdrawn", "exposed_to_internet", after)
	stale, err := repo.StaleExposureSources(ctx, cutoff, []string{"withdrawn"})
	require.NoError(t, err)
	require.Equal(t, []string{"withdrawn"}, stale, "the version half a second before the sweep is stale")

	insert("superseded", "runs_image", before)
	insert("delete-control", "runs_image", before)
	require.NoError(t, ch.Exec(ctx, "DELETE FROM graph_edges WHERE src_id = 'delete-control' AND synced_at < toDateTime(?) SETTINGS lightweight_deletes_sync = 1", cutoff.Unix()))
	if affected {
		require.Equal(t, []string{"delete-control"}, srcs("SELECT src_id FROM graph_edges WHERE src_id = 'delete-control'"),
			"ClickHouse %s is in the affected range, but a DateTime delete bound reached the boundary-second part", version)
	}
	insert("superseded", "runs_image", after)

	require.NoError(t, repo.RetractExposure(ctx, []string{"withdrawn"}, cutoff))
	require.NoError(t, repo.RetireSupersededEdges(ctx, []Edge{{SrcID: "superseded", DstID: "internet", EdgeType: "runs_image"}}, cutoff))

	versionsLeft := func(src string) []uint64 {
		t.Helper()
		var out []uint64
		require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
			for rows.Next() {
				var newer uint64
				if err := rows.Scan(&newer); err != nil {
					return err
				}
				out = append(out, newer)
			}
			return rows.Err()
		}, "SELECT toUInt64(synced_at > fromUnixTimestamp64Nano(toInt64(?))) FROM graph_edges WHERE src_id = ? ORDER BY synced_at", cutoff.UnixNano(), src))
		return out
	}
	require.Equal(t, []uint64{1}, versionsLeft("withdrawn"), "the delete removed the version before the sweep and kept the newer one")
	require.Equal(t, []uint64{1}, versionsLeft("superseded"), "the delete removed the version before the cutoff and kept the newer one")
}

// chPrunesDateTime64Boundary reports whether a ClickHouse version() is in the
// range upstream issue 127270 affects: 26.3 up to 26.8.36.2.
func chPrunesDateTime64Boundary(t *testing.T, version string) bool {
	t.Helper()
	var v [4]int
	parts := strings.SplitN(version, ".", 4)
	for i := range parts {
		n, err := strconv.Atoi(strings.TrimFunc(parts[i], func(r rune) bool { return r < '0' || r > '9' }))
		require.NoError(t, err, "version %q", version)
		v[i] = n
	}
	from, fixed := [4]int{26, 3, 0, 0}, [4]int{26, 8, 36, 3}
	return !versionBefore(v, from) && versionBefore(v, fixed)
}

func versionBefore(a, b [4]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}
