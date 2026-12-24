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

// A package below the owner-routing band still takes its environment from
// where it runs: through an image, the workloads that run the image. A repo
// that merely depends on it places nothing.
func TestRoutingOf_PackageEnvironmentFromRunners(t *testing.T) {
	ctx := context.Background()
	pkg := "pkg:deb/debian/openssl@3.0.11"
	f := finding.Finding{ID: "f", Source: "supply_chain", ResourceType: "package", ResourceID: pkg}
	edge := func(src, dst, typ string) asset.Edge { return asset.Edge{SrcID: src, DstID: dst, EdgeType: typ} }
	lineage := func(podEnvs map[string]string) fakeRunnerLineage {
		l := fakeRunnerLineage{
			fakeLineage: fakeLineage{into: map[string][]asset.Edge{
				pkg:     {edge("img-1", pkg, "runs_package"), edge("repo-1", pkg, "depends_on")},
				"img-1": nil,
			}},
			assets: map[string]asset.Asset{
				"img-1":  {ID: "img-1", Type: "container_image"},
				"repo-1": {ID: "repo-1", Type: "github_repo"},
			},
		}
		for pod, env := range podEnvs {
			l.into["img-1"] = append(l.into["img-1"], edge(pod, "img-1", "runs_image"))
			l.assets[pod] = asset.Asset{ID: pod, Type: "k8s_pod", Metadata: map[string]string{asset.MetaDeclaredEnvironment: env}}
		}
		return l
	}
	route := func(l fakeRunnerLineage) string {
		s := NewService(&fakeFindingWriter{}, &fakeSignalRepo{}, nil, WithOwnerResolver(tagOwnerResolver{}, nil), WithPackageRunners(l))
		_, env := s.routingOf(ctx, f, seedRead{fetched: true, err: asset.ErrNotFound}, ThresholdHigh-1)
		return env
	}

	require.Equal(t, "staging", route(lineage(map[string]string{"pod-a": "staging", "pod-b": "dev"})))
	require.Equal(t, "prod", route(lineage(map[string]string{"pod-a": "dev", "pod-b": "prod"})))
	require.Equal(t, "unknown", route(lineage(map[string]string{"pod-a": "staging", "pod-b": ""})),
		"an unclassified pod could be the production one")
	require.Equal(t, "unknown", route(lineage(nil)), "an image nothing runs, with no environment of its own")

	l := lineage(map[string]string{"pod-a": "staging"})
	l.err = context.DeadlineExceeded
	require.Empty(t, route(l), "a failed read leaves the environment unresolved, never unknown")
}

// A finding on an image itself is placed by the workloads that run it.
func TestRoutingOf_ImageEnvironmentFromWorkloads(t *testing.T) {
	ctx := context.Background()
	img := asset.Asset{ID: "img-1", Type: "container_image", Metadata: map[string]string{asset.MetaDeclaredEnvironment: "dev"}}
	l := fakeRunnerLineage{
		fakeLineage: fakeLineage{into: map[string][]asset.Edge{"img-1": {{SrcID: "svc-1", DstID: "img-1", EdgeType: "runs_image"}}}},
		assets:      map[string]asset.Asset{"svc-1": {ID: "svc-1", Type: "ecs_service", Tags: map[string]string{"env": "staging"}}},
	}
	s := NewService(&fakeFindingWriter{}, &fakeSignalRepo{}, nil, WithPackageRunners(l))
	f := finding.Finding{ID: "f", ResourceID: "img-1", ResourceType: "container_image"}
	_, env := s.routingOf(ctx, f, seedRead{asset: img, fetched: true}, 0)
	require.Equal(t, "staging", env, "where it runs, not the registry account's declaration")

	l.into = nil
	s = NewService(&fakeFindingWriter{}, &fakeSignalRepo{}, nil, WithPackageRunners(l))
	_, env = s.routingOf(ctx, f, seedRead{asset: img, fetched: true}, 0)
	require.Equal(t, "dev", env, "an image nothing runs keeps its own")
}
