//go:build integration

package asset

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// TestCarryForward_AgainstClickHouse writes a registry listing's image row and
// an SBOM's package row, then rows from writers that know neither fact, and
// reads back that the stored facts survived through the real query.
func TestCarryForward_AgainstClickHouse(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()

	p := "carry-" + uuid.NewString()
	t.Cleanup(func() {
		_ = ch.Exec(context.Background(), "DELETE FROM assets WHERE startsWith(id,?) SETTINGS mutations_sync=1", p)
	})
	img, pkg := p+"-image", p+"-pkg"
	svc := NewService(NewCHRepo(ch))
	listedAt := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	require.NoError(t, svc.Ingest(ctx, []Asset{
		{ID: img, Type: "container_image", Provider: ProviderAWS, LastSeen: listedAt,
			Metadata: map[string]string{MetaInRegistry: "true", MetaPushedAt: "2026-12-01T00:00:00Z"}},
		{ID: pkg, Type: "package", Provider: ProviderGitHub, LastSeen: listedAt, Metadata: map[string]string{}},
	}, nil))
	// Two later writes that know neither fact: the second reads the first's
	// carried row, so the facts must survive a carry of a carry.
	for range 2 {
		time.Sleep(1100 * time.Millisecond) // synced_at has second resolution on older rows
		require.NoError(t, svc.Ingest(ctx, []Asset{
			{ID: img, Type: "container_image", Provider: ProviderKubernetes, LastSeen: time.Now(), Metadata: map[string]string{"image_ref": "web:1"}},
			{ID: pkg, Type: "package", LastSeen: time.Now(), Metadata: map[string]string{}},
		}, nil))
	}

	rows, err := NewCHRepo(ch).ByIDs(ctx, []string{img, pkg})
	require.NoError(t, err)
	byID := map[string]Asset{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	require.Equal(t, "true", byID[img].Metadata[MetaInRegistry])
	require.Equal(t, "2026-12-01T00:00:00Z", byID[img].Metadata[MetaPushedAt])
	require.Equal(t, listedAt.Format(time.RFC3339), byID[img].Metadata[MetaInRegistryAsOf])
	require.Equal(t, ProviderKubernetes, byID[img].Provider, "the writer's own facts are its own")
	require.Equal(t, ProviderGitHub, byID[pkg].Provider)
}

// A write whose stored-facts read fails must fail, not write without them.
func TestCarryForward_ReadErrorFailsTheWrite(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	require.NoError(t, ch.Close())

	err = NewService(NewCHRepo(ch)).Ingest(ctx, []Asset{
		{ID: "carry-closed-" + uuid.NewString(), Type: "container_image", LastSeen: time.Now(), Metadata: map[string]string{}},
	}, nil)
	require.ErrorContains(t, err, "carryForward")
}
