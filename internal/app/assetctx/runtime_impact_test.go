package assetctx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
)

type fakeImpactAssets struct {
	rows     []asset.Asset
	edges    []asset.Edge
	rowsErr  error
	edgesErr error
}

func (f *fakeImpactAssets) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	if f.rowsErr != nil {
		return nil, f.rowsErr
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []asset.Asset
	for _, a := range f.rows {
		if want[a.ID] {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeImpactAssets) EdgesOutBatch(_ context.Context, ids []string, typ string) ([]asset.Edge, error) {
	if f.edgesErr != nil {
		return nil, f.edgesErr
	}
	var out []asset.Edge
	for _, e := range f.edges {
		for _, id := range ids {
			if e.SrcID == id && e.EdgeType == typ {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

var impactDigest = "sha256:" + strings.Repeat("ef", 32)

func impactFixture() *fakeImpactAssets {
	return &fakeImpactAssets{
		rows: []asset.Asset{{
			ID: podID + "/container/api", Type: "container", Region: "prod",
			Metadata: map[string]string{"image_digest": impactDigest, "image": "registry.example.test/payments:1.2"},
		}},
		edges: []asset.Edge{
			{SrcID: "image/" + impactDigest, DstID: "pkg:deb/debian/openssl@3.0.11", EdgeType: "runs_package"},
			{SrcID: "image/" + impactDigest, DstID: "pkg:deb/debian/openssl@3.0.11", EdgeType: "runs_package"},
			{SrcID: "image/" + impactDigest, DstID: "pkg:deb/debian/zlib@1.2", EdgeType: "runs_package"},
		},
	}
}

func impactRules() []runtimeevent.RuleSummary {
	return []runtimeevent.RuleSummary{{Source: "falco", Rule: "Terminal shell in container",
		Latest: runtimeevent.Event{Namespace: "shop", Pod: "payments-api-6b8f-x1", Container: "api"}}}
}

// The sampled container's inventoried image is joined to the open findings on
// its packages and the workload's internet exposure.
func TestRuntimeImpact_JoinsImageFindingsAndExposure(t *testing.T) {
	ff := &fakeImageFindings{fs: []finding.Finding{
		{ID: "a", ResourceID: "pkg:deb/debian/openssl@3.0.11", Severity: finding.SeverityCritical, KnownExploited: true},
		{ID: "b", ResourceID: "pkg:deb/debian/openssl@3.0.11", Severity: finding.SeverityHigh},
		{ID: "c", ResourceID: "pkg:deb/debian/zlib@1.2", Severity: finding.SeverityLow},
	}}
	g := fakeGraph{pods: []asset.Asset{ownedPod}}
	svc := NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithWorkloads(g, ff).WithRuntimeImpact(impactFixture())
	imp := svc.RuntimeImpact(context.Background(), deployment, impactRules())

	require.True(t, imp.ImagesKnown)
	require.Len(t, imp.Images, 1)
	m := imp.Images[0]
	require.Equal(t, "image/"+impactDigest, m.ImageID)
	require.Equal(t, []string{podID + "/container/api"}, m.Containers)
	require.True(t, m.FindingsKnown)
	require.Equal(t, 3, m.Open, "a package listed twice is counted once")
	require.Equal(t, 1, m.Critical)
	require.Equal(t, 1, m.High)
	require.Equal(t, 1, m.KnownExploited)
	require.True(t, imp.ExposureKnown)
	require.Equal(t, exposureNone, imp.InternetExposure)
}

// Every failed read is unknown, never empty or none.
func TestRuntimeImpact_UnknownIsNotEmpty(t *testing.T) {
	g := fakeGraph{pods: []asset.Asset{ownedPod}}
	rowsDown := impactFixture()
	rowsDown.rowsErr = errors.New("ch down")
	imp := NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithWorkloads(g, &fakeImageFindings{}).
		WithRuntimeImpact(rowsDown).RuntimeImpact(context.Background(), deployment, impactRules())
	require.False(t, imp.ImagesKnown)

	edgesDown := impactFixture()
	edgesDown.edgesErr = errors.New("ch down")
	imp = NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithWorkloads(g, &fakeImageFindings{}).
		WithRuntimeImpact(edgesDown).RuntimeImpact(context.Background(), deployment, impactRules())
	require.True(t, imp.ImagesKnown)
	require.False(t, imp.Images[0].FindingsKnown)

	imp = NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithWorkloads(g, &fakeImageFindings{err: errors.New("down")}).
		WithRuntimeImpact(impactFixture()).RuntimeImpact(context.Background(), deployment, impactRules())
	require.False(t, imp.Images[0].FindingsKnown)

	g.inErr = errors.New("walk failed")
	imp = NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithWorkloads(g, &fakeImageFindings{}).
		WithRuntimeImpact(impactFixture()).RuntimeImpact(context.Background(), deployment, impactRules())
	require.False(t, imp.ExposureKnown)
	require.Empty(t, imp.InternetExposure, "an unmeasured exposure is never none")

	imp = NewService(fakeBlast{a: deployment}, assetFindingsByID()).RuntimeImpact(context.Background(), deployment, impactRules())
	require.False(t, imp.ImagesKnown, "not wired is unknown")
}

// A container the inventory states no digest for joins nothing: the sensor's
// image name is never used.
func TestRuntimeImpact_NeverUsesTheSensorsImageName(t *testing.T) {
	f := impactFixture()
	f.rows[0].Metadata = map[string]string{"image": "registry.example.test/payments:1.2"}
	rules := impactRules()
	rules[0].Latest.Image = "registry.example.test/payments@" + impactDigest
	imp := NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithWorkloads(fakeGraph{}, &fakeImageFindings{}).
		WithRuntimeImpact(f).RuntimeImpact(context.Background(), deployment, rules)
	require.True(t, imp.ImagesKnown)
	require.Empty(t, imp.Images)
	require.Equal(t, 1, imp.UnresolvedContainers, "the empty list says so: one sampled container is not matched")
}

// A sampled container missing from the inventory, and images past the cap,
// are counted, so a short list is never read as all the containers run.
func TestRuntimeImpact_CountsWhatTheListLeavesOut(t *testing.T) {
	f := impactFixture()
	rules := impactRules()
	rules = append(rules, runtimeevent.RuleSummary{Source: "falco", Rule: "gone",
		Latest: runtimeevent.Event{Namespace: "shop", Pod: "gone-1", Container: "x"}})
	for i := range maxImpactImages + 2 {
		pod := fmt.Sprintf("p-%02d", i)
		id := "prod/pod/shop/" + pod + "/container/c"
		f.rows = append(f.rows, asset.Asset{ID: id, Type: "container", Region: "prod",
			Metadata: map[string]string{"image_digest": "sha256:" + strings.Repeat(fmt.Sprintf("%02x", i), 32)}})
		rules = append(rules, runtimeevent.RuleSummary{Source: "falco", Rule: pod,
			Latest: runtimeevent.Event{Namespace: "shop", Pod: pod, Container: "c"}})
	}
	imp := NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithWorkloads(fakeGraph{}, &fakeImageFindings{}).
		WithRuntimeImpact(f).RuntimeImpact(context.Background(), deployment, rules)
	require.True(t, imp.ImagesKnown)
	require.Len(t, imp.Images, maxImpactImages)
	require.Equal(t, 1, imp.UnresolvedContainers)
	require.Equal(t, 3, imp.OmittedImages, "13 distinct images, 10 shown")
}

// The investigation carries the reader's impact beside the events.
func TestInvestigate_CarriesRuntimeImpact(t *testing.T) {
	ev := &fakeEvents{sums: impactRules(), known: true,
		impact: &runtimeevent.Impact{ImagesKnown: true, ExposureKnown: true, InternetExposure: exposurePossible}}
	out := NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithRuntimeEvents(ev).
		Investigate(context.Background(), deployment, match, 20)
	v, ok := out["runtime_impact"].(*runtimeevent.ImpactView)
	require.True(t, ok)
	require.Equal(t, exposurePossible, v.InternetExposure)
	require.NotNil(t, v.Images)
}
