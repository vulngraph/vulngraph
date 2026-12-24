package enrich

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func TestEnvOfRunners(t *testing.T) {
	const (
		prod, stg, dev, unk = asset.EnvProd, asset.EnvStaging, asset.EnvDev, asset.EnvUnknown
	)
	for _, tc := range []struct {
		name     string
		envs     []asset.Environment
		complete bool
		want     asset.Environment
	}{
		{"nothing runs it", nil, true, unk},
		{"production anywhere is production", []asset.Environment{dev, prod, unk}, false, prod},
		{"every runner known: the most production-like", []asset.Environment{dev, stg, dev}, true, stg},
		{"one dev runner", []asset.Environment{dev}, true, dev},
		{"an unclassified runner could be the production one", []asset.Environment{stg, unk}, true, unk},
		{"a sample cannot prove non-production", []asset.Environment{stg, stg}, false, unk},
		{"the zero value is not a stage", []asset.Environment{""}, true, unk},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, envOfRunners(tc.envs, tc.complete))
		})
	}
}

// runsImage records pod -runs_image-> image in both directions of the fake,
// so LineageSources (into) and LineageTargets (from) agree.
func runsImage(l *fakeRunnerLineage, pod, img string) {
	e := asset.Edge{SrcID: pod, DstID: img, EdgeType: "runs_image"}
	if l.into == nil {
		l.into = map[string][]asset.Edge{}
	}
	if l.from == nil {
		l.from = map[string][]asset.Edge{}
	}
	l.into[img] = append(l.into[img], e)
	l.from[pod] = append(l.from[pod], e)
}

// A package below the owner-routing band still takes its environment from
// where it runs: through an image, the workloads that run the image. A repo
// that merely depends on it places nothing.
func TestRoutingOf_PackageEnvironmentFromRunners(t *testing.T) {
	ctx := context.Background()
	pkg := "pkg:deb/debian/openssl@3.0.11"
	f := finding.Finding{ID: "f", Source: "supply_chain", ResourceType: "package", ResourceID: pkg}
	edge := func(src, dst, typ string) asset.Edge { return asset.Edge{SrcID: src, DstID: dst, EdgeType: typ} }
	// lineage: img-1 ships the package and is run by the pods; img-2, when
	// asked for, also ships it and nothing runs it.
	lineage := func(podEnvs map[string]string, withImg2 bool, img2 asset.Asset) fakeRunnerLineage {
		l := fakeRunnerLineage{
			fakeLineage: fakeLineage{into: map[string][]asset.Edge{
				pkg: {edge("img-1", pkg, "runs_package"), edge("repo-1", pkg, "depends_on")},
			}},
			assets: map[string]asset.Asset{
				"img-1":  {ID: "img-1", Type: "container_image"},
				"repo-1": {ID: "repo-1", Type: "github_repo"},
			},
		}
		if withImg2 {
			l.into[pkg] = append(l.into[pkg], edge("img-2", pkg, "runs_package"))
			l.assets["img-2"] = img2
		}
		for pod, env := range podEnvs {
			runsImage(&l, pod, "img-1")
			l.assets[pod] = asset.Asset{ID: pod, Type: "k8s_pod", Metadata: map[string]string{asset.MetaDeclaredEnvironment: env}}
		}
		return l
	}
	route := func(l fakeRunnerLineage) string {
		s := NewService(&fakeFindingWriter{}, &fakeSignalRepo{}, nil, WithOwnerResolver(tagOwnerResolver{}, nil), WithPackageRunners(l))
		_, env := s.routingOf(ctx, f, seedRead{fetched: true, err: asset.ErrNotFound}, ThresholdHigh-1)
		return env
	}
	none := asset.Asset{}

	require.Equal(t, "staging", route(lineage(map[string]string{"pod-a": "staging", "pod-b": "dev"}, false, none)))
	require.Equal(t, "prod", route(lineage(map[string]string{"pod-a": "dev", "pod-b": "prod"}, false, none)))
	require.Equal(t, "unknown", route(lineage(map[string]string{"pod-a": "staging", "pod-b": ""}, false, none)),
		"an unclassified pod could be the production one")
	require.Equal(t, "unknown", route(lineage(nil, false, none)), "an image nothing runs, with no environment of its own")

	unrun := asset.Asset{ID: "img-2", Type: "container_image", Metadata: map[string]string{asset.MetaDeclaredEnvironment: "dev"}}
	require.Equal(t, "unknown", route(lineage(map[string]string{"pod-a": "dev"}, true, unrun)),
		"a second image nothing runs is not placed by the first image's dev pod, nor by its registry's declaration")
	unrunProd := asset.Asset{ID: "img-2", Type: "container_image", Tags: map[string]string{"env": "prod"}}
	require.Equal(t, "prod", route(lineage(map[string]string{"pod-a": "dev"}, true, unrunProd)),
		"an image whose own tag says prod is prod wherever it runs")

	l := lineage(map[string]string{"pod-a": "staging"}, false, none)
	l.err = context.DeadlineExceeded
	require.Empty(t, route(l), "a failed read leaves the environment unresolved, never unknown")
}

// A finding on an image itself is placed by the workloads that run it.
func TestRoutingOf_ImageEnvironmentFromWorkloads(t *testing.T) {
	ctx := context.Background()
	img := asset.Asset{ID: "img-1", Type: "container_image", Metadata: map[string]string{asset.MetaDeclaredEnvironment: "dev"}}
	l := fakeRunnerLineage{assets: map[string]asset.Asset{"svc-1": {ID: "svc-1", Type: "ecs_service", Tags: map[string]string{"env": "staging"}}}}
	runsImage(&l, "svc-1", "img-1")
	s := NewService(&fakeFindingWriter{}, &fakeSignalRepo{}, nil, WithPackageRunners(l))
	f := finding.Finding{ID: "f", ResourceID: "img-1", ResourceType: "container_image"}
	_, env := s.routingOf(ctx, f, seedRead{asset: img, fetched: true}, 0)
	require.Equal(t, "staging", env, "where it runs, not the registry account's declaration")

	l.into, l.from = nil, nil
	s = NewService(&fakeFindingWriter{}, &fakeSignalRepo{}, nil, WithPackageRunners(l))
	_, env = s.routingOf(ctx, f, seedRead{asset: img, fetched: true}, 0)
	require.Equal(t, "unknown", env, "a missing runs_image edge is not evidence: the registry's declaration does not place it")

	prodImg := asset.Asset{ID: "img-1", Type: "container_image", Tags: map[string]string{"env": "prod"}}
	_, env = s.routingOf(ctx, f, seedRead{asset: prodImg, fetched: true}, 0)
	require.Equal(t, "prod", env)
}
