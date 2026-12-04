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

func TestIsExposedEdgeUsesLatestFreshTier(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	admin, err := db.NewCH(ctx, dsn, 1)
	require.NoError(t, err)
	defer admin.Close()
	database := fmt.Sprintf("test_exposure_versions_%d", time.Now().UnixNano())
	require.NoError(t, admin.Exec(ctx, "CREATE DATABASE "+database))
	defer func() { require.NoError(t, admin.Exec(ctx, "DROP DATABASE "+database+" SYNC")) }()
	require.NoError(t, admin.Exec(ctx, "CREATE TABLE "+database+".graph_edges AS graph_edges"))
	require.NoError(t, admin.Exec(ctx, "CREATE TABLE "+database+".assets AS assets"))
	require.NoError(t, admin.Exec(ctx, "SYSTEM STOP MERGES "+database+".graph_edges"))

	endpoint, err := url.Parse(dsn)
	require.NoError(t, err)
	endpoint.Path = "/" + database
	ch, err := db.NewCH(ctx, endpoint.String(), 1)
	require.NoError(t, err)
	defer ch.Close()
	repo := NewCHRepo(ch)
	insert := func(id, dst, tier string, hoursAgo int) {
		t.Helper()
		require.NoError(t, ch.Exec(ctx, `INSERT INTO graph_edges
			(src_id,src_type,dst_id,dst_type,edge_type,properties,synced_at)
			VALUES (?, 'k8s_pod', ?, 'internet', 'exposed_to_internet', ?, ?)`,
			id, dst, tier, time.Now().Add(-time.Duration(hoursAgo)*time.Hour)))
	}
	const confirmed = `{"public_access":"confirmed"}`
	const possible = `{"public_access":"possible"}`
	// Insert the older row last so the answer must follow the version clock.
	insert("downgraded", "internet", possible, 1)
	insert("downgraded", "internet", confirmed, 2)
	insert("upgraded", "internet", confirmed, 1)
	insert("upgraded", "internet", possible, 2)
	insert("network", "internet", "{}", 1)
	insert("stale", "internet", confirmed, 50)
	insert("multi", "internet", possible, 1)
	insert("multi", "internet", confirmed, 2)
	insert("multi", "other", confirmed, 3)

	grades := []struct{ id, raw, tier string }{
		{"explicit-empty", `{"public_access":""}`, PublicAccessPossible},
		{"unknown", `{"public_access":"unknown"}`, PublicAccessPossible},
		{"none", `{"public_access":"none"}`, PublicAccessNone},
		{"typo", `{"public_access":"comfirmed"}`, PublicAccessPossible},
		{"bad-string", "{oops", PublicAccessPossible},
		{"bad-root", "[]", PublicAccessPossible},
		{"bad-root-null", "null", PublicAccessPossible},
		{"bad-tier", `{"public_access":42}`, PublicAccessPossible},
		{"null-tier", `{"public_access":null}`, PublicAccessPossible},
		{"legacy-via", `{"via":"network"}`, PublicAccessConfirmed},
		{"legacy-empty", "", PublicAccessConfirmed},
		{"confirmed-with-extra", `{"public_access":"confirmed","unused":42}`, PublicAccessConfirmed},
		{"duplicate", `{"public_access":"confirmed","public_access":"possible"}`, PublicAccessPossible},
	}
	for _, g := range grades {
		insert(g.id, "internet", g.raw, 1)
	}
	for _, p := range []SyncProjection{{}, {EdgePropertyKeys: []string{EdgePropPublicAccess}}} {
		found, err := repo.AllEdgesForSync(ctx, p)
		require.NoError(t, err)
		require.False(t, found.BulkPassFailed)
		actual := map[string]string{}
		for _, e := range found.Edges {
			actual[e.SrcID] = ExposureEdgeTier(e.Properties)
		}
		for _, g := range grades {
			require.Equal(t, g.tier, actual[g.id], g.id)
			direct, err := repo.AnyConfirmedExposure(ctx, []string{g.id})
			require.NoError(t, err)
			require.Equal(t, g.tier == PublicAccessConfirmed, direct, g.id)
		}
	}

	// Multiple currently confirmed relationships on one VM count once. A change
	// to either type label cannot give an older tier a second logical identity.
	insert("multi", "third", confirmed, 2)
	insert("label-change", "internet", confirmed, 2)
	require.NoError(t, ch.Exec(ctx, `INSERT INTO graph_edges
  (src_id,src_type,dst_id,dst_type,edge_type,properties,synced_at)
  VALUES ('label-change','different-type','internet','other-type','exposed_to_internet',?,?)`, possible, time.Now().Add(-time.Hour)))
	ids := []string{"multi", "multi", "downgraded", "upgraded", "network", "stale", "absent", "label-change", "bad-string", "duplicate", "explicit-empty"}
	confirmedIDs, err := repo.ConfirmedExposureIDs(ctx, ids)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"multi", "upgraded", "network"}, confirmedIDs)
	empty, err := repo.ConfirmedExposureIDs(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, empty)
	_, err = repo.ConfirmedExposureIDs(ctx, make([]string, 1001))
	require.ErrorContains(t, err, "too many endpoints")
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"downgraded", false},
		{"upgraded", true},
		{"network", true},
		{"stale", false},
		{"multi", true},
		{"absent", false},
	} {
		t.Run(tc.id, func(t *testing.T) {
			got, err := repo.IsExposedEdge(ctx, tc.id)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
			batched, err := repo.AnyConfirmedExposure(ctx, []string{tc.id})
			require.NoError(t, err)
			require.Equal(t, tc.want, batched)
		})
	}
}
