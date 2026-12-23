//go:build integration

package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
)

// ecsAfterECRCollector returns one digest twice, the ECR listing's row first
// and the ECS task's row last: the order that, written as two rows with the
// same version, left the stored image with no registry verdict.
type ecsAfterECRCollector struct{ digest string }

func (s ecsAfterECRCollector) Collect(context.Context, map[string]string) (collect.Result, error) {
	now := time.Now()
	ref := "111122223333.dkr.ecr.eu-west-1.amazonaws.com/web:1.2.3"
	ecr := collect.ImageAsset(collect.RunningImage{Ref: ref, Digest: s.digest}, asset.ProviderAWS, "eu-west-1", "111122223333", now)
	ecr.Metadata[asset.MetaInRegistry] = "true"
	ecr.Metadata["pushed_at"] = "2026-12-01T00:00:00Z"
	ecs := collect.ImageAsset(collect.RunningImage{Ref: ref, Digest: s.digest}, asset.ProviderAWS, "eu-west-1", "111122223333", now)
	return collect.Result{Assets: []asset.Asset{ecr, ecs}}, nil
}

func TestSyncWorker_ImageRegistryFactsSurviveAWorkloadRow(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	connSvc := connector.NewService(connector.NewPGRepo(pool), cipher)
	assetSvc := asset.NewService(asset.NewCHRepo(ch))

	suffix := time.Now().Format("150405.000000")
	digest := "sha256:merge" + suffix
	imageID := collect.ImageAssetID(digest)
	created, err := connSvc.Create(ctx, connector.TypeGitHub, "it-image-merge-"+suffix,
		map[string]string{"app_id": "1", "installation_id": "2", "private_key_pem": "k"}, "")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM connectors WHERE id = $1", created.ID)
		_ = ch.Exec(context.Background(), "ALTER TABLE assets DELETE WHERE id = ?", imageID)
	})

	registry := collect.NewRegistry()
	registry.Register(connector.TypeGitHub, ecsAfterECRCollector{digest: digest})
	w := &SyncWorker{connectors: connSvc, registry: registry, assets: assetSvc,
		findings: finding.NewService(finding.NewCHRepo(ch)), checks: checks.Default()}
	require.NoError(t, w.Work(ctx, &river.Job[SyncConnectorArgs]{Args: SyncConnectorArgs{ConnectorID: created.ID}}))

	loc, err := assetSvc.Locations(ctx, imageID, asset.LocationsFilter{})
	require.NoError(t, err)
	require.Len(t, loc.Images, 1)
	im := loc.Images[0]
	require.True(t, im.InRegistryKnown)
	require.True(t, im.InRegistry, "the ECS row must not erase the ECR listing's verdict")
	require.Equal(t, "2026-12-01T00:00:00Z", im.PushedAt)
}

// podImageCollector is a Kubernetes-like connector: it runs the digest and
// knows nothing about the registry. ref is what its pods report.
type podImageCollector struct{ digest, ref string }

func (s *podImageCollector) Collect(context.Context, map[string]string) (collect.Result, error) {
	now := time.Now()
	return collect.Result{Assets: []asset.Asset{{
		ID: collect.ImageAssetID(s.digest), Name: "web", Type: "container_image", Provider: asset.ProviderKubernetes,
		Region: "prod-cluster", Metadata: map[string]string{"image_id": s.digest, "image_ref": s.ref, "cluster": "prod-cluster"},
		DiscoveredAt: now, LastSeen: now,
	}}}, nil
}

// Two connectors: the AWS-like one records the registry facts, then a
// Kubernetes-like one writes its own row for the same digest. The second row
// replaces the first whole in ClickHouse, so the facts survive only if the
// write carries them forward.
func TestSyncWorker_ImageRegistryFactsSurviveAnotherConnector(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	connSvc := connector.NewService(connector.NewPGRepo(pool), cipher)
	assetSvc := asset.NewService(asset.NewCHRepo(ch))
	findingSvc := finding.NewService(finding.NewCHRepo(ch))

	suffix := time.Now().Format("150405.000000")
	digest := "sha256:twoconn" + suffix
	imageID := collect.ImageAssetID(digest)
	t.Cleanup(func() {
		_ = ch.Exec(context.Background(), "ALTER TABLE assets DELETE WHERE id = ?", imageID)
	})
	create := func(name string) connector.Connector {
		created, err := connSvc.Create(ctx, connector.TypeGitHub, name+suffix,
			map[string]string{"app_id": "1", "installation_id": "2", "private_key_pem": "k"}, "")
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = pool.Exec(context.Background(), "DELETE FROM connectors WHERE id = $1", created.ID) })
		return created
	}
	sync := func(c connector.Connector, col collect.Collector) {
		registry := collect.NewRegistry()
		registry.Register(connector.TypeGitHub, col)
		w := &SyncWorker{connectors: connSvc, registry: registry, assets: assetSvc, findings: findingSvc, checks: checks.Default()}
		require.NoError(t, w.Work(ctx, &river.Job[SyncConnectorArgs]{Args: SyncConnectorArgs{ConnectorID: c.ID}}))
	}
	sync(create("it-ecr-"), ecsAfterECRCollector{digest: digest})
	time.Sleep(1100 * time.Millisecond) // a later write version than the ECR row's
	pod := &podImageCollector{digest: digest, ref: "web:1.2.3"}
	k8s := create("it-k8s-")
	sync(k8s, pod)

	// The connector's stored hash is of what its collector saw, not of the
	// carried row, so its next sweep's identical row is unchanged.
	fresh, err := pod.Collect(ctx, nil)
	require.NoError(t, err)
	stampProvenance(fresh.Assets, k8s)
	hashes, err := connSvc.GetAssetHashes(ctx, k8s.ID)
	require.NoError(t, err)
	require.Equal(t, asset.ContentHash(fresh.Assets[0]), hashes[imageID].Hash)

	// A second sweep with a genuinely changed field writes the change log,
	// diffing the stored (carried) row against the collector's: the change is
	// logged, and the registry facts its row never had are not logged as removed.
	time.Sleep(1100 * time.Millisecond)
	pod.ref = "web:1.2.4"
	sync(k8s, pod)
	changes, err := assetSvc.ChangeLog(ctx, imageID, 100)
	require.NoError(t, err)
	var fields []string
	for _, c := range changes {
		fields = append(fields, c.Field)
	}
	require.Contains(t, fields, "meta:image_ref", "the change log was written for this sweep")
	for _, f := range []string{"meta:in_registry", "meta:pushed_at", "meta:in_registry_as_of"} {
		require.NotContains(t, fields, f)
	}

	got, err := assetSvc.Get(ctx, imageID)
	require.NoError(t, err)
	require.Equal(t, asset.ProviderKubernetes, got.Provider, "the Kubernetes row is the stored one")
	loc, err := assetSvc.Locations(ctx, imageID, asset.LocationsFilter{})
	require.NoError(t, err)
	require.Len(t, loc.Images, 1)
	require.True(t, loc.Images[0].InRegistryKnown, "the Kubernetes row must not erase the ECR listing's verdict")
	require.True(t, loc.Images[0].InRegistry)
	require.Equal(t, "2026-12-01T00:00:00Z", loc.Images[0].PushedAt)
}
