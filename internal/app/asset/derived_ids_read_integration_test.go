//go:build integration

package asset

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/migrations"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// GetAsset and ByIDs read the derivation tables only for the ids they look up.
// Through asset_versions_with_derivations, every lookup aggregated the whole
// pinned risk generation and every drift annotation (the soak's enrich queue
// never drained). The answers must match the view's for risk set either way,
// drift set, cleared and stale, and an asset with no derivation.
func TestLookupsByIDReadOnlyTheirDerivations(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	admin, err := db.NewCH(ctx, dsn, 1)
	require.NoError(t, err)
	defer admin.Close()
	database := fmt.Sprintf("test_derived_ids_%d", time.Now().UnixNano())
	require.NoError(t, admin.Exec(ctx, "CREATE DATABASE "+database))
	defer func() {
		require.NoError(t, admin.Exec(context.WithoutCancel(ctx), "DROP DATABASE "+database+" SYNC"))
	}()
	for _, table := range []string{"assets", "asset_finding_risk", "asset_annotations"} {
		require.NoError(t, admin.Exec(ctx, "CREATE TABLE "+database+"."+table+" AS "+table))
	}
	endpoint, err := url.Parse(dsn)
	require.NoError(t, err)
	endpoint.Path = "/" + database
	ch, err := db.NewCH(ctx, endpoint.String(), 1)
	require.NoError(t, err)
	defer ch.Close()
	// The reference reads the view as migration 00005 defines it, over this
	// database's tables.
	b, err := migrations.FS.ReadFile("clickhouse/00005_asset_derivations.sql")
	require.NoError(t, err)
	view := string(b)
	view = view[strings.Index(view, "CREATE VIEW asset_versions_with_derivations"):]
	require.NoError(t, ch.Exec(ctx, view[:strings.Index(view, ";")]))

	// Unrelated ids fill both derivation tables. Few unrelated assets: their
	// pruning is the idx_id bloom filter's, which this test does not measure.
	const unrelated, unrelatedAssets = 1000000, 10000
	// About a dozen 8192-row granules across the three tables (targets, the
	// generation marker, bloom false positives); the view reads at least 2M.
	const maxReadRows = 24 * 8192
	generation := time.Now().UTC().Truncate(time.Second).Unix()
	digest := strings.Repeat("e", 64)
	require.NoError(t, ch.Exec(ctx, `INSERT INTO assets (id,name,type,provider,metadata,risk_score,discovered_at,last_seen,synced_at)
 SELECT concat('unrelated-',leftPad(toString(number),7,'0')),'u',if(number%2=0,'ec2_instance','declared_k8s_workload'),'aws','{}',
 toUInt8(number%50),now(),now(),now64(9) FROM numbers(?)`, unrelatedAssets))
	require.NoError(t, ch.Exec(ctx, `INSERT INTO asset_finding_risk (generation,digest,id,risk_score,pinned)
 SELECT toDateTime64(?,9),?,concat('unrelated-',leftPad(toString(number),7,'0')),toUInt8(60+number%40),1 FROM numbers(?)`, generation, digest, unrelated))
	require.NoError(t, ch.Exec(ctx, `INSERT INTO asset_annotations (source,id,observed_at,input_key,patch)
 SELECT 'k8s_manifest_drift',concat('unrelated-',leftPad(toString(number),7,'0')),now64(9),'k','{"drift":"x"}' FROM numbers(?)`, unrelated))

	manifest := map[string]string{"manifest_key": "deploy/web.yaml", "live_type": "k8s_deployment", "namespace": "prod", "drift": "old"}
	now := time.Now().UTC().Truncate(time.Second)
	prefix := "target-" + uuid.NewString()
	ids := []string{prefix + "-risk", prefix + "-low", prefix + "-drift", prefix + "-clear", prefix + "-stale", prefix + "-plain"}
	repo := NewCHRepo(ch)
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{
		{ID: ids[0], Name: "risk-old", Type: "ec2_instance", Provider: ProviderAWS, RiskScore: 10, LastSeen: now, DiscoveredAt: now},
		{ID: ids[1], Name: "low", Type: "ec2_instance", Provider: ProviderAWS, RiskScore: 90, LastSeen: now, DiscoveredAt: now},
		{ID: ids[2], Name: "drift", Type: "declared_k8s_workload", Provider: ProviderAWS, Metadata: manifest, LastSeen: now, DiscoveredAt: now},
		{ID: ids[3], Name: "clear", Type: "declared_k8s_workload", Provider: ProviderAWS, Metadata: manifest, LastSeen: now, DiscoveredAt: now},
		{ID: ids[4], Name: "stale", Type: "declared_k8s_workload", Provider: ProviderAWS, Metadata: manifest, LastSeen: now, DiscoveredAt: now},
		{ID: ids[5], Name: "plain", Type: "ec2_instance", Provider: ProviderAWS, RiskScore: 5, LastSeen: now, DiscoveredAt: now},
	}))
	// A second version: the lookup still returns the newest row.
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{
		{ID: ids[0], Name: "risk", Type: "ec2_instance", Provider: ProviderAWS, RiskScore: 10, LastSeen: now, DiscoveredAt: now},
	}))
	require.NoError(t, ch.Exec(ctx, `INSERT INTO asset_finding_risk (generation,digest,id,risk_score,pinned) VALUES
 (toDateTime64(?,9),?,?,70,1),(toDateTime64(?,9),?,?,20,1),(toDateTime64(?,9),?,'',0,1)`,
		generation, digest, ids[0], generation, digest, ids[1], generation, digest))
	// manifest's input key: its manifest_key, live_type and namespace.
	require.NoError(t, ch.Exec(ctx, `INSERT INTO asset_annotations (source,id,observed_at,input_key,patch)
 SELECT 'k8s_manifest_drift',?,now64(9),concat('deploy/web.yaml',char(0),'k8s_deployment',char(0),'prod'),'{"drift":"replicas"}'
 UNION ALL SELECT 'k8s_manifest_drift',?,now64(9),concat('deploy/web.yaml',char(0),'k8s_deployment',char(0),'prod'),'{"drift":""}'
 UNION ALL SELECT 'k8s_manifest_drift',?,now64(9),'other-input','{"drift":"image"}'`,
		ids[2], ids[3], ids[4]))

	// reference is the lookup as it read before: through the view.
	reference := func(ctx context.Context, lookup []string) map[string]Asset {
		placeholders, args := dbutil.CHIn(lookup)
		out := map[string]Asset{}
		require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
			for rows.Next() {
				a, err := scanAsset(rows)
				if err != nil {
					return err
				}
				out[a.ID] = a
			}
			return rows.Err()
		}, assetArgMaxSelect+" WHERE id IN ("+placeholders+") GROUP BY id", args...))
		return out
	}
	logged := func(comment string) context.Context {
		return ch.WithQuerySettings(ctx, map[string]any{"log_comment": comment, "log_queries": 1, "log_queries_probability": 1})
	}
	viewComment := "derived-ids-view-" + uuid.NewString()
	want := reference(logged(viewComment), ids)
	require.Len(t, want, len(ids))
	require.Equal(t, "risk", want[ids[0]].Name)
	require.Equal(t, uint8(70), want[ids[0]].RiskScore)
	require.Equal(t, uint8(90), want[ids[1]].RiskScore)
	require.Equal(t, "replicas", want[ids[2]].Metadata["drift"])
	require.NotContains(t, want[ids[3]].Metadata, "drift")
	require.Equal(t, "old", want[ids[4]].Metadata["drift"])
	require.Equal(t, uint8(5), want[ids[5]].RiskScore)

	readRows := func(comment string) uint64 {
		require.NoError(t, admin.Exec(ctx, "SYSTEM FLUSH LOGS"))
		var queries, rowsRead uint64
		require.NoError(t, admin.Select(ctx, func(rows driver.Rows) error {
			if !rows.Next() {
				return fmt.Errorf("missing query telemetry")
			}
			return rows.Scan(&queries, &rowsRead)
		}, `SELECT count(),sum(read_rows) FROM system.query_log WHERE type='QueryFinish' AND log_comment=?`, comment))
		require.EqualValues(t, 1, queries, comment)
		return rowsRead
	}
	viewRows := readRows(viewComment)

	for _, id := range ids {
		comment := "derived-ids-get-" + uuid.NewString()
		got, err := repo.GetAsset(logged(comment), id)
		require.NoError(t, err)
		require.Equal(t, want[id], got, id)
		rowsRead := readRows(comment)
		require.Less(t, rowsRead, uint64(maxReadRows), "GetAsset(%s) read %d rows; the view read %d", id, rowsRead, viewRows)
	}
	_, err = repo.GetAsset(ctx, prefix+"-missing")
	require.ErrorIs(t, err, ErrNotFound)

	comment := "derived-ids-by-ids-" + uuid.NewString()
	got, err := repo.ByIDs(logged(comment), append(append([]string{}, ids...), prefix+"-missing"))
	require.NoError(t, err)
	byID := map[string]Asset{}
	for _, a := range got {
		byID[a.ID] = a
	}
	require.Equal(t, want, byID)
	rowsRead := readRows(comment)
	require.Less(t, rowsRead, uint64(maxReadRows), "ByIDs read %d rows; the view read %d", rowsRead, viewRows)
	t.Logf("view=%d by_ids=%d read_rows", viewRows, rowsRead)
}
