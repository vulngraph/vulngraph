//go:build integration

package asset

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// TestLocations_AgainstClickHouse reads a package's install locations through
// the real queries: fresh runs_package/runs_image/defined_in edges count, an
// edge no producer has re-stamped for days does not, and the image cap reports
// truncation.
func TestLocations_AgainstClickHouse(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()

	p := "locations-" + uuid.NewString()
	t.Cleanup(func() {
		_ = ch.Exec(context.Background(), "DELETE FROM assets WHERE startsWith(id,?) SETTINGS mutations_sync=1", p)
		_ = ch.Exec(context.Background(), "DELETE FROM graph_edges WHERE startsWith(src_id,?) OR startsWith(dst_id,?) SETTINGS mutations_sync=1", p, p)
	})
	pkg := "pkg:pypi/" + p + "@1.0"
	imgRunning, imgRegistry, imgStale := p+"-image-run", p+"-image-reg", p+"-image-stale"
	now := time.Now()
	repo := NewCHRepo(ch)
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{
		{ID: pkg, Name: "lib", Type: "package", LastSeen: now},
		{ID: imgRunning, Name: "111122223333.dkr.ecr.eu-west-1.amazonaws.com/example/app:2.0", Type: "container_image", Provider: ProviderAWS,
			Region: "eu-west-1", AccountID: "111122223333", LastSeen: now,
			Metadata: map[string]string{"image_id": "sha256:run", "in_registry": "true", "pushed_at": "2026-01-02T03:04:05Z"}},
		{ID: imgRegistry, Name: "444455556666.dkr.ecr.eu-west-1.amazonaws.com/example/lib", Type: "container_image", Provider: ProviderAWS,
			AccountID: "444455556666", LastSeen: now, Metadata: map[string]string{"image_id": "sha256:reg"}},
		{ID: imgStale, Name: "example/stale", Type: "container_image", LastSeen: now},
		{ID: p + "-pod", Name: "app-0", Type: "k8s_pod", Provider: ProviderKubernetes, Region: "prod-cluster",
			Metadata: map[string]string{"namespace": "web"}, LastSeen: now},
		{ID: p + "-pod-gone", Name: "app-gone", Type: "k8s_pod", Provider: ProviderKubernetes, Region: "prod-cluster", LastSeen: now},
		{ID: p + "-repo", Name: "example/app", Type: "github_repo", LastSeen: now},
	}))
	require.NoError(t, repo.UpsertEdges(ctx, []Edge{
		{SrcID: imgRunning, SrcType: "container_image", DstID: pkg, DstType: "package", EdgeType: "runs_package"},
		{SrcID: imgRegistry, SrcType: "container_image", DstID: pkg, DstType: "package", EdgeType: "runs_package"},
		{SrcID: p + "-pod", SrcType: "k8s_pod", DstID: imgRunning, DstType: "container_image", EdgeType: "runs_image"},
		{SrcID: imgRunning, SrcType: "container_image", DstID: p + "-repo", DstType: "github_repo", EdgeType: "defined_in",
			Properties: map[string]string{"provenance": "image_ref", "confidence": "medium"}},
	}))
	// Not re-stamped for 72h: gone as far as every reader is concerned.
	require.NoError(t, ch.Batch(ctx,
		`INSERT INTO graph_edges (src_id, src_type, dst_id, dst_type, edge_type, properties, synced_at)`,
		func(b driver.Batch) error {
			if err := b.Append(imgStale, "container_image", pkg, "package", "runs_package", "{}", now.Add(-72*time.Hour)); err != nil {
				return err
			}
			for i := range 5 {
				if err := b.Append(fmt.Sprintf("%s-vm-%d", p, i), "ec2_instance", pkg, "package", "runs_package", "{}", now); err != nil {
					return err
				}
			}
			return b.Append(p+"-pod-gone", "k8s_pod", imgRunning, "container_image", "runs_image", "{}", now.Add(-72*time.Hour))
		}))

	loc, err := NewService(repo).Locations(ctx, pkg, LocationsFilter{})
	require.NoError(t, err)
	require.Len(t, loc.Images, 2, "the stale edge's image is not an install location")
	require.False(t, loc.Truncated)
	require.Equal(t, imgRunning, loc.Images[0].ID, "running images sort first")
	run := loc.Images[0]
	require.Equal(t, "111122223333.dkr.ecr.eu-west-1.amazonaws.com/example/app", run.Repository)
	require.Equal(t, "2.0", run.Tag)
	require.Equal(t, "sha256:run", run.Digest)
	require.Equal(t, "111122223333", run.AccountID)
	require.True(t, run.InRegistry)
	require.Equal(t, 1, run.RunningCount, "a runs_image edge nobody re-stamped is not a running workload")
	require.Equal(t, RunningWorkload{ID: p + "-pod", Type: "k8s_pod", Name: "app-0", Cluster: "prod-cluster", Namespace: "web"}, run.Running[0])
	require.Equal(t, []ImageOwner{{ID: p + "-repo", Name: "example/app", Provenance: "image_ref", Confidence: "medium"}}, run.Owners)
	require.Zero(t, loc.Images[1].RunningCount)
	require.Empty(t, loc.Images[1].Owners)
	require.Equal(t, []string{"111122223333", "444455556666"}, loc.AccountIDs())
	require.Equal(t, 5, loc.OtherRunners, "VMs are counted apart from images")
	require.True(t, loc.OtherRunnersKnown)
	require.False(t, loc.OtherRunnersAtLeast)

	capped, err := NewService(repo).Locations(ctx, pkg, LocationsFilter{Limit: 1})
	require.NoError(t, err)
	require.Len(t, capped.Images, 1)
	require.True(t, capped.Truncated)
	require.Equal(t, 5, capped.OtherRunners, "five VM runners did not use up the image limit")

	scoped, err := NewService(repo).Locations(ctx, pkg, LocationsFilter{AccountIn: []string{"444455556666"}})
	require.NoError(t, err)
	require.Len(t, scoped.Images, 1)
	require.Equal(t, imgRegistry, scoped.Images[0].ID)
	require.False(t, scoped.OtherRunnersKnown)
	require.True(t, scoped.OwnersWithheld)

}

// TestLiveIDs_LongIDsAreChunked sends more id bytes than one query can carry
// (EKS pod ids run to ~160 bytes): the read must be chunked, not fail with
// max_query_size, and still return exactly the live ids.
func TestLiveIDs_LongIDsAreChunked(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	p := "liveids-" + uuid.NewString()
	t.Cleanup(func() {
		_ = ch.Exec(context.Background(), "DELETE FROM assets WHERE startsWith(id,?) SETTINGS mutations_sync=1", p)
	})
	pad := strings.Repeat("x", 150)
	var ids []string
	var rows []Asset
	for i := range 2500 {
		id := fmt.Sprintf("%s/%s/%05d", p, pad, i)
		ids = append(ids, id)
		if i%50 == 0 {
			rows = append(rows, Asset{ID: id, Name: "pod", Type: "k8s_pod", LastSeen: time.Now()})
		}
	}
	repo := NewCHRepo(ch)
	require.NoError(t, repo.UpsertAssets(ctx, rows))
	live, err := repo.LiveIDs(ctx, ids)
	require.NoError(t, err)
	require.Len(t, live, len(rows))
}
