package asset

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const testPkgID = "pkg:pypi/example-lib@1.2.0"

// locationsFixture is a package installed in two images (one running in two
// pods, one registry-only), the first with a repository linked.
func locationsFixture() *fakeRepo {
	f := newFakeRepo()
	f.assets[testPkgID] = Asset{ID: testPkgID, Name: "example-lib", Type: "package"}
	f.assets["image/sha256:aaa"] = Asset{
		ID: "image/sha256:aaa", Name: "111122223333.dkr.ecr.eu-west-1.amazonaws.com/example/app:1.0", Type: "container_image",
		Provider: ProviderAWS, Region: "eu-west-1", AccountID: "111122223333", LastSeen: time.Now(),
		Metadata: map[string]string{"image_id": "sha256:aaa", "in_registry": "true", "pushed_at": "2026-01-02T03:04:05Z"},
	}
	f.assets["image/sha256:bbb"] = Asset{
		ID: "image/sha256:bbb", Name: "444455556666.dkr.ecr.eu-west-1.amazonaws.com/example/other", Type: "container_image",
		Provider: ProviderAWS, Region: "eu-west-1", AccountID: "444455556666", LastSeen: time.Now(),
		Metadata: map[string]string{"image_id": "sha256:bbb", "in_registry": "true"},
	}
	f.assets["pod/1"] = Asset{ID: "pod/1", Name: "app-1", Type: "k8s_pod", Provider: ProviderKubernetes, Region: "prod-cluster", AccountID: "111122223333", Metadata: map[string]string{"namespace": "web"}}
	f.assets["pod/2"] = Asset{ID: "pod/2", Name: "app-2", Type: "k8s_pod", Provider: ProviderKubernetes, Region: "prod-cluster", AccountID: "111122223333", Metadata: map[string]string{"namespace": "web"}}
	f.assets["repo/example/app"] = Asset{ID: "repo/example/app", Name: "example/app", Type: "github_repo"}
	// One fresh ECS cluster whose workloads are read: the workload inventory is
	// complete, so an image no workload runs is measured as not running.
	f.assets["ecs/main"] = Asset{ID: "ecs/main", Type: "ecs_cluster", LastSeen: time.Now(), Metadata: map[string]string{"standalone_tasks": "0"}}
	f.addEdge(Edge{SrcID: "image/sha256:aaa", SrcType: "container_image", DstID: testPkgID, DstType: "package", EdgeType: "runs_package"})
	f.addEdge(Edge{SrcID: "image/sha256:bbb", SrcType: "container_image", DstID: testPkgID, DstType: "package", EdgeType: "runs_package"})
	f.addEdge(Edge{SrcID: "pod/1", SrcType: "k8s_pod", DstID: "image/sha256:aaa", DstType: "container_image", EdgeType: "runs_image"})
	f.addEdge(Edge{SrcID: "pod/2", SrcType: "k8s_pod", DstID: "image/sha256:aaa", DstType: "container_image", EdgeType: "runs_image"})
	f.addEdge(Edge{SrcID: "image/sha256:aaa", SrcType: "container_image", DstID: "repo/example/app", DstType: "github_repo", EdgeType: "defined_in",
		Properties: map[string]string{"provenance": "image_ref", "confidence": "medium"}})
	return f
}

func (f *fakeRepo) addEdge(e Edge) { f.edges[e.SrcID] = append(f.edges[e.SrcID], e) }

func imageByID(t *testing.T, l Locations, id string) InstalledImage {
	t.Helper()
	for _, im := range l.Images {
		if im.ID == id {
			return im
		}
	}
	require.FailNow(t, "image not in locations", id)
	return InstalledImage{}
}

func TestLocations_PackageImagesWorkloadsAndOwner(t *testing.T) {
	svc := NewService(locationsFixture())
	l, err := svc.Locations(context.Background(), testPkgID, LocationsFilter{})
	require.NoError(t, err)

	require.Len(t, l.Images, 2)
	require.False(t, l.Truncated)
	require.Equal(t, 1, l.RunningImageCount())
	require.Equal(t, []string{"111122223333", "444455556666"}, l.AccountIDs())
	require.Equal(t, "image/sha256:aaa", l.Images[0].ID, "running images sort first")

	running := imageByID(t, l, "image/sha256:aaa")
	require.Equal(t, "111122223333.dkr.ecr.eu-west-1.amazonaws.com/example/app", running.Repository)
	require.Equal(t, "1.0", running.Tag)
	require.Equal(t, "sha256:aaa", running.Digest)
	require.True(t, running.InRegistry)
	require.Equal(t, "2026-01-02T03:04:05Z", running.PushedAt)
	require.Equal(t, 2, running.RunningCount)
	require.True(t, running.RunningKnown)
	require.Equal(t, RunningWorkload{ID: "pod/1", Type: "k8s_pod", Name: "app-1", Cluster: "prod-cluster", Namespace: "web", AccountID: "111122223333"}, running.Running[0])
	require.Equal(t, []ImageOwner{{ID: "repo/example/app", Name: "example/app", Provenance: "image_ref", Confidence: "medium"}}, running.Owners)

	registryOnly := imageByID(t, l, "image/sha256:bbb")
	require.Zero(t, registryOnly.RunningCount)
	require.True(t, registryOnly.RunningKnown, "a complete workload read that found none is a measurement")
	require.Empty(t, registryOnly.Running)
	require.Empty(t, registryOnly.Owners, "no linking evidence is unknown, not unowned")
	require.Empty(t, registryOnly.Tag)
}

// The locations read and repository_lineage's deploy_state share
// ClassifyDeploy: an image with no workload is "not running" only while every
// container runtime has a workload inventory.
func TestLocations_RunningKnownFollowsWorkloadInventory(t *testing.T) {
	tests := []struct {
		name      string
		repo      func(*fakeRepo) Repo
		wantKnown bool
		wantGap   string
	}{
		{"complete inventory", func(f *fakeRepo) Repo { return f }, true, ""},
		{"an EKS cluster has no workload inventory", func(f *fakeRepo) Repo {
			f.assets["eks/prod"] = Asset{ID: "eks/prod", Type: "eks_cluster", LastSeen: time.Now()}
			return f
		}, false, "1 container runtime has no workload inventory (1 EKS cluster)"},
		{"no inventory source at all", func(f *fakeRepo) Repo {
			delete(f.assets, "ecs/main")
			return f
		}, false, "no workload inventory source exists (no ECS, Kubernetes or Cloud Run inventory)"},
		{"inventory unreadable", func(f *fakeRepo) Repo {
			return &failingListRepo{fakeRepo: f}
		}, false, "the workload inventory could not be read"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l, err := NewService(tc.repo(locationsFixture())).Locations(context.Background(), testPkgID, LocationsFilter{})
			require.NoError(t, err, "an unread inventory is unknown, never a failed locations read")
			idle := imageByID(t, l, "image/sha256:bbb")
			require.Zero(t, idle.RunningCount)
			require.Equal(t, tc.wantKnown, idle.RunningKnown)
			require.Equal(t, tc.wantGap, l.RunningGap)
			require.True(t, imageByID(t, l, "image/sha256:aaa").RunningKnown, "a running workload is a measurement whatever the coverage")
		})
	}
}

// An ECS service that resolved only some running containers' digests keeps its
// stored runs_image edges, earlier deployments' included. Reading those as
// running said a two-task service ran eleven images. Only the images its sweep
// resolved are running; the rest are unknown.
func TestLocations_IncompleteImageSetLeavesStaleEdgesUnknown(t *testing.T) {
	tests := []struct {
		name          string
		meta          map[string]string
		wantStaleRuns int
		wantKnown     bool
		wantGap       string
		wantCurrent   int
	}{
		{"set complete", map[string]string{}, 1, true, "", 3},
		{"stale edge on an incomplete set", map[string]string{MetaRunningImageIDs: "image/sha256:aaa"}, 0, false, unconfirmedRunnerGap, 3},
		{"no digest resolved", map[string]string{MetaRunningImageIDs: ""}, 0, false, unconfirmedRunnerGap, 2},
		{"both images resolved", map[string]string{MetaRunningImageIDs: "image/sha256:aaa,image/sha256:bbb"}, 1, true, "", 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := locationsFixture()
			f.assets["svc/serve"] = Asset{ID: "svc/serve", Name: "serve", Type: "ecs_service", AccountID: "111122223333", Metadata: tc.meta}
			f.addEdge(Edge{SrcID: "svc/serve", SrcType: "ecs_service", DstID: "image/sha256:aaa", DstType: "container_image", EdgeType: "runs_image"})
			f.addEdge(Edge{SrcID: "svc/serve", SrcType: "ecs_service", DstID: "image/sha256:bbb", DstType: "container_image", EdgeType: "runs_image"})
			l, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{})
			require.NoError(t, err)

			stale := imageByID(t, l, "image/sha256:bbb")
			require.Equal(t, tc.wantStaleRuns, stale.RunningCount)
			require.Equal(t, tc.wantKnown, stale.RunningKnown)
			require.Equal(t, tc.wantGap, l.RunningGap)
			current := imageByID(t, l, "image/sha256:aaa")
			require.Equal(t, tc.wantCurrent, current.RunningCount, "only the runners that resolved it count")
			require.True(t, current.RunningKnown, "the pods running it are a measurement")
		})
	}
}

// An account-limited caller is shown only its accounts' workloads, so only its
// accounts' sources and unread runtimes decide whether "runs on nothing" is
// known, and only those are named to it: a source elsewhere observes nothing
// it is shown. An unscoped caller is judged estate-wide: an image can be
// pulled and run from any account.
func TestLocations_RunningCoverageIsScopedToTheCallersAccounts(t *testing.T) {
	const other, own = "999900001111", "444455556666"
	tests := []struct {
		name      string
		sourceIn  string
		eksIn     string
		accountIn []string
		wantKnown bool
		wantGap   string
	}{
		{"unscoped, runtime in another account", own, other, nil, false, "1 container runtime has no workload inventory (1 EKS cluster)"},
		{"scoped, runtime in another account", own, other, []string{own}, true, ""},
		{"scoped, runtime with no account", own, "", []string{own}, true, ""},
		{"scoped, runtime in the caller's account", own, own, []string{own}, false, "1 container runtime has no workload inventory (1 EKS cluster)"},
		{"scoped, the only source is in another account", other, other, []string{own}, false, "no workload inventory source exists (no ECS, Kubernetes or Cloud Run inventory)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := locationsFixture()
			src := f.assets["ecs/main"]
			src.AccountID = tc.sourceIn
			f.assets["ecs/main"] = src
			f.assets["eks/x"] = Asset{ID: "eks/x", Type: "eks_cluster", AccountID: tc.eksIn, LastSeen: time.Now()}
			l, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{AccountIn: tc.accountIn})
			require.NoError(t, err)
			idle := imageByID(t, l, "image/sha256:bbb")
			require.Zero(t, idle.RunningCount)
			require.Equal(t, tc.wantKnown, idle.RunningKnown)
			require.Equal(t, tc.wantGap, l.RunningGap)
		})
	}
}

func TestWorkloadInventoryIn(t *testing.T) {
	inv := WorkloadInventory{Sources: 2, SourceAccounts: []string{"2", "3"}, Unread: []UnreadRuntime{{ID: "a", AccountID: "1"}, {ID: "b", AccountID: "2"}, {ID: "c"}}}
	require.Equal(t, inv, inv.In(nil), "no accounts is the whole estate")
	require.Equal(t, WorkloadInventory{Sources: 1, SourceAccounts: []string{"2"}, Unread: []UnreadRuntime{{ID: "b", AccountID: "2"}}}, inv.In([]string{"2"}))
	require.True(t, inv.In([]string{"3"}).Complete())
	require.False(t, inv.In([]string{"4"}).Complete(), "no source in the caller's accounts observes nothing it is shown")
	cut := WorkloadInventory{Sources: 1, SourceAccounts: []string{"3"}, Truncated: true}
	require.False(t, cut.In([]string{"3"}).Complete(), "a cut read stays incomplete in every scope")
}

func TestLocations_NoImages(t *testing.T) {
	f := newFakeRepo()
	f.assets[testPkgID] = Asset{ID: testPkgID, Type: "package"}
	l, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{})
	require.NoError(t, err)
	require.Empty(t, l.Images)
	require.Zero(t, l.OtherRunners)
}

func TestLocations_NonImageRunnersAreCountedNotListed(t *testing.T) {
	f := locationsFixture()
	f.addEdge(Edge{SrcID: "vm/1", SrcType: "ec2_instance", DstID: testPkgID, DstType: "package", EdgeType: "runs_package"})
	l, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{})
	require.NoError(t, err)
	require.Len(t, l.Images, 2)
	require.Equal(t, 1, l.OtherRunners)
}

func TestLocations_MissingImageRowKeepsDigestFromID(t *testing.T) {
	f := locationsFixture()
	delete(f.assets, "image/sha256:bbb")
	l, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{})
	require.NoError(t, err)
	im := imageByID(t, l, "image/sha256:bbb")
	require.Equal(t, "sha256:bbb", im.Digest)
	require.Empty(t, im.AccountID)
}

func TestLocations_ReadErrorsAreErrors(t *testing.T) {
	t.Run("hydration", func(t *testing.T) {
		f := locationsFixture()
		svc := NewService(f)
		f.byIDsErr = errors.New("clickhouse down")
		_, err := svc.Locations(context.Background(), testPkgID, LocationsFilter{})
		require.Error(t, err)
	})
	t.Run("running workloads", func(t *testing.T) {
		f := locationsFixture()
		f.runnersErr = errors.New("clickhouse down")
		_, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{})
		require.ErrorIs(t, err, f.runnersErr)
	})
}

func TestLocations_UnknownAssetAndWrongType(t *testing.T) {
	f := locationsFixture()
	f.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket"}
	svc := NewService(f)
	_, err := svc.Locations(context.Background(), "nope", LocationsFilter{})
	require.ErrorIs(t, err, ErrNotFound)
	_, err = svc.Locations(context.Background(), "bucket", LocationsFilter{})
	require.ErrorIs(t, err, ErrNoLocations)
}

func TestLocations_TruncatesImages(t *testing.T) {
	f := newFakeRepo()
	f.assets[testPkgID] = Asset{ID: testPkgID, Type: "package"}
	for i := range 5 {
		id := fmt.Sprintf("image/sha256:%03d", i)
		f.assets[id] = Asset{ID: id, Name: "example/app", Type: "container_image", AccountID: "111122223333"}
		f.addEdge(Edge{SrcID: id, SrcType: "container_image", DstID: testPkgID, DstType: "package", EdgeType: "runs_package"})
	}
	l, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{Limit: 3})
	require.NoError(t, err)
	require.Len(t, l.Images, 3)
	require.True(t, l.Truncated)
}

func TestLocations_RunningCutShortIsUnknownForImagesWithNone(t *testing.T) {
	f := locationsFixture()
	// A cap of one edge: image aaa shows one workload, image bbb is unmeasured.
	svc := NewService(&cappedRunners{fakeRepo: f, cap: 1})
	l, err := svc.Locations(context.Background(), testPkgID, LocationsFilter{})
	require.NoError(t, err)
	require.True(t, l.RunningTruncated)
	require.Equal(t, 1, imageByID(t, l, "image/sha256:aaa").RunningCount)
	require.False(t, imageByID(t, l, "image/sha256:bbb").RunningKnown)
}

type cappedRunners struct {
	*fakeRepo
	cap int
}

func (c *cappedRunners) RunnersOfImages(ctx context.Context, ids []string, _ int) ([]Edge, bool, error) {
	return c.fakeRepo.RunnersOfImages(ctx, ids, c.cap)
}

func TestLocations_ContainerImageListsItself(t *testing.T) {
	l, err := NewService(locationsFixture()).Locations(context.Background(), "image/sha256:aaa", LocationsFilter{})
	require.NoError(t, err)
	require.Len(t, l.Images, 1)
	require.Equal(t, 2, l.Images[0].RunningCount)
	require.Len(t, l.Images[0].Owners, 1)
}

func TestLocations_AccountScope(t *testing.T) {
	svc := NewService(locationsFixture())
	l, err := svc.Locations(context.Background(), testPkgID, LocationsFilter{AccountIn: []string{"444455556666"}})
	require.NoError(t, err)
	require.Len(t, l.Images, 1)
	require.Equal(t, "image/sha256:bbb", l.Images[0].ID)

	// Out-of-scope workloads of an in-scope image are not counted.
	l, err = svc.Locations(context.Background(), testPkgID, LocationsFilter{AccountIn: []string{"111122223333"}})
	require.NoError(t, err)
	require.Len(t, l.Images, 1)
	require.Equal(t, 2, l.Images[0].RunningCount)

	// An image outside the scope reads as absent.
	_, err = svc.Locations(context.Background(), "image/sha256:aaa", LocationsFilter{AccountIn: []string{"444455556666"}})
	require.ErrorIs(t, err, ErrNotFound)
}

// The live bug: an ECS service's region was reported as its cluster.
func TestLocations_WorkloadClusterIsNeverARegion(t *testing.T) {
	cases := []struct {
		name     string
		workload Asset
		want     string
	}{
		{
			name: "ECS service names its cluster",
			workload: Asset{Type: "ecs_service", Provider: ProviderAWS, Region: "eu-west-1",
				Metadata: map[string]string{"cluster": "arn:aws:ecs:eu-west-1:111122223333:cluster/prod"}},
			want: "prod",
		},
		{
			name: "a cluster recorded by name is kept",
			workload: Asset{Type: "ecs_service", Provider: ProviderAWS, Region: "eu-west-1",
				Metadata: map[string]string{"cluster": "prod"}},
			want: "prod",
		},
		{
			name:     "Kubernetes workload: the collector records the cluster as its region",
			workload: Asset{Type: "k8s_pod", Provider: ProviderKubernetes, Region: "prod-cluster", Metadata: map[string]string{}},
			want:     "prod-cluster",
		},
		{
			name:     "a workload in no cluster has none, not its region",
			workload: Asset{Type: "cloud_run_service", Provider: ProviderGCP, Region: "us-central1", Metadata: map[string]string{}},
			want:     "",
		},
		{
			name:     "an ECS service with no recorded cluster has none, not its region",
			workload: Asset{Type: "ecs_service", Provider: ProviderAWS, Region: "eu-west-1", Metadata: map[string]string{}},
			want:     "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeRepo()
			f.assets["image/sha256:aaa"] = Asset{ID: "image/sha256:aaa", Type: "container_image", Metadata: map[string]string{"image_id": "sha256:aaa"}}
			w := c.workload
			w.ID, w.Name = "workload/1", "w"
			f.assets[w.ID] = w
			f.addEdge(Edge{SrcID: w.ID, SrcType: w.Type, DstID: "image/sha256:aaa", DstType: "container_image", EdgeType: "runs_image"})
			l, err := NewService(f).Locations(context.Background(), "image/sha256:aaa", LocationsFilter{})
			require.NoError(t, err)
			im := imageByID(t, l, "image/sha256:aaa")
			require.Len(t, im.Running, 1)
			require.Equal(t, c.want, im.Running[0].Cluster)
		})
	}
}

// An image row without a registry verdict is unknown, not "not in a registry".
func TestLocations_RegistryVerdictKeepsUnknownApartFromFalse(t *testing.T) {
	now := time.Now()
	fresh, stale := now.Add(-time.Hour), now.Add(-CarriedFactHorizon-time.Hour)
	cases := []struct {
		name      string
		verdict   string
		lastSeen  time.Time
		asOf      string
		wantIn    bool
		wantKnown bool
		wantAsOf  string
	}{
		{name: "listed by a registry", verdict: "true", lastSeen: fresh, wantIn: true, wantKnown: true},
		{name: "seen only running", lastSeen: fresh},
		{name: "a stray false is not a proof of absence", verdict: "false", lastSeen: fresh},
		{name: "a listing not refreshed within the horizon is unknown", verdict: "true", lastSeen: stale},
		{
			name: "a fresh carried verdict says when its listing read the image", verdict: "true", lastSeen: now,
			asOf: fresh.UTC().Format(time.RFC3339), wantIn: true, wantKnown: true, wantAsOf: fresh.UTC().Format(time.RFC3339),
		},
		{
			name: "a carried verdict older than the horizon is unknown, however recent the row", verdict: "true", lastSeen: now,
			asOf: stale.UTC().Format(time.RFC3339),
		},
		{name: "an unreadable listing time is unknown", verdict: "true", lastSeen: now, asOf: "yesterday"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeRepo()
			meta := map[string]string{"image_id": "sha256:aaa", MetaPushedAt: "2026-12-01T00:00:00Z"}
			if c.verdict != "" {
				meta[MetaInRegistry] = c.verdict
			}
			if c.asOf != "" {
				meta[MetaInRegistryAsOf] = c.asOf
			}
			f.assets["image/sha256:aaa"] = Asset{ID: "image/sha256:aaa", Type: "container_image", LastSeen: c.lastSeen, Metadata: meta}
			l, err := NewService(f).Locations(context.Background(), "image/sha256:aaa", LocationsFilter{})
			require.NoError(t, err)
			im := imageByID(t, l, "image/sha256:aaa")
			require.Equal(t, c.wantIn, im.InRegistry)
			require.Equal(t, c.wantKnown, im.InRegistryKnown)
			require.Equal(t, c.wantAsOf, im.InRegistryAsOf)
			require.Equal(t, "2026-12-01T00:00:00Z", im.PushedAt, "a push time does not expire with the verdict")
			resp := ToLocationsResponse(l)
			require.Equal(t, c.wantKnown, resp.Images[0].InRegistryKnown, "the wire carries the known flag")
			require.Equal(t, c.wantAsOf, resp.Images[0].InRegistryAsOf)
		})
	}
}
