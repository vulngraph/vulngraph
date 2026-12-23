//go:build integration

package asset

import (
	"context"
	"errors"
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
	require.Equal(t, listedAt.Format(time.RFC3339), byID[pkg].Metadata[MetaProviderAsOf])

	// The SBOM wrote the package at listedAt and never again: past the horizon
	// an image scan's row no longer carries its provider.
	svc.now = func() time.Time { return listedAt.Add(CarriedFactHorizon + time.Hour) }
	time.Sleep(1100 * time.Millisecond)
	require.NoError(t, svc.Ingest(ctx, []Asset{{ID: pkg, Type: "package", LastSeen: time.Now(), Metadata: map[string]string{}}}, nil))
	rows, err = NewCHRepo(ch).ByIDs(ctx, []string{pkg})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Empty(t, rows[0].Provider, "a provider whose source stopped writing it clears after the horizon")
}

// failingCarryRepo is ClickHouse whose stored-facts read fails.
type failingCarryRepo struct{ *CHRepo }

func (failingCarryRepo) CarriedFacts(context.Context, []string) (map[string]CarriedFacts, error) {
	return nil, errors.New("carried facts unavailable")
}

// A write whose stored-facts read fails still writes, without the facts: the
// image then reads unknown, never false, and the sweep is not lost.
func TestCarryForward_ReadErrorWritesWithoutFacts(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	img := "carry-fail-" + uuid.NewString()
	t.Cleanup(func() {
		_ = ch.Exec(context.Background(), "DELETE FROM assets WHERE id = ? SETTINGS mutations_sync=1", img)
	})
	require.NoError(t, NewService(NewCHRepo(ch)).Ingest(ctx, []Asset{{ID: img, Type: "container_image", LastSeen: time.Now(),
		Metadata: map[string]string{"image_id": "sha256:x", MetaInRegistry: "true"}}}, nil))
	time.Sleep(1100 * time.Millisecond)

	svc := NewService(failingCarryRepo{NewCHRepo(ch)})
	require.NoError(t, svc.Ingest(ctx, []Asset{{ID: img, Type: "container_image", LastSeen: time.Now(),
		Metadata: map[string]string{"image_id": "sha256:x", "image_ref": "web:1"}}}, nil))
	loc, err := svc.Locations(ctx, img, LocationsFilter{})
	require.NoError(t, err)
	require.Len(t, loc.Images, 1)
	require.False(t, loc.Images[0].InRegistryKnown)
	require.Equal(t, "web", loc.Images[0].Repository, "the pod row was written")
}
