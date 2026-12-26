package main

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/jobs"
)

// An enrich page reads the confirmed exposure of the resources the graph
// cannot place once, and every finding on them answers from that read.
func TestPreloadExposurePage_OneReadPerPage(t *testing.T) {
	assets := &stubExposedFallback{exposedIDs: map[string]bool{"pkg-1": true}}
	g := &engineGraphCtx{
		graph:          idSignalGraph{sigs: map[string]graphstore.NodeSignals{"role-1": {Exposed: true, InternetHops: 1}}},
		assetsFallback: assets,
	}
	var _ jobs.ExposurePagePreloader = g
	var _ jobs.ExposurePagePreloader = remoteGraphCtx{engineGraphCtx: g}
	var _ jobs.ExposurePagePreloader = &graphCtxSvc{}

	ctx := g.PreloadExposurePage(context.Background(), []string{"pkg-1", "role-1", "pkg-2"})
	require.Equal(t, [][]string{{"pkg-1", "pkg-2"}}, assets.batches, "one read, only for what the graph cannot place")

	for _, c := range []struct {
		resource string
		want     bool
	}{{"pkg-1", true}, {"pkg-1", true}, {"pkg-2", false}, {"role-1", true}} {
		got, err := g.IsExposedEdge(ctx, c.resource)
		require.NoError(t, err)
		require.Equal(t, c.want, got, c.resource)
	}
	require.Len(t, assets.batches, 1)
	require.Zero(t, assets.calls, "findings on the page read nothing more")

	_, err := g.IsExposedEdge(ctx, "pkg-3")
	require.NoError(t, err)
	require.Equal(t, 1, assets.calls, "a resource off the page reads alone")
}

// A failed page read answers every resource it covered as unmeasured (an
// error the fingerprint carries forward), never as not exposed.
func TestPreloadExposurePage_FailedReadIsUnmeasured(t *testing.T) {
	assets := &stubExposedFallback{exposed: true, err: errors.New("clickhouse unavailable")}
	g := &engineGraphCtx{graph: idSignalGraph{}, assetsFallback: assets}
	ctx := g.PreloadExposurePage(context.Background(), []string{"pkg-1"})

	_, err := g.IsExposedEdge(ctx, "pkg-1")
	require.Error(t, err)
	require.Len(t, assets.batches, 1)
	require.Zero(t, assets.calls, "the failure is the page's answer, not retried per finding")

	svc := &graphCtxSvc{assets: assets}
	_, err = svc.IsExposedEdge(svc.PreloadExposurePage(context.Background(), []string{"pkg-1"}), "pkg-1")
	require.Error(t, err)
	require.Zero(t, assets.calls)
}

// A page larger than one read's bound is read in bounded batches.
func TestPreloadExposurePage_BatchesLargePages(t *testing.T) {
	assets := &stubExposedFallback{}
	ids := make([]string, exposureReadMaxIDs+1)
	for i := range ids {
		ids[i] = fmt.Sprintf("pkg-%d", i)
	}
	preloadExposurePage(context.Background(), assets, ids)
	require.Len(t, assets.batches, 2)
	require.Len(t, assets.batches[0], exposureReadMaxIDs)
	require.Equal(t, context.Background(), (&graphCtxSvc{assets: assets}).PreloadExposurePage(context.Background(), nil), "an empty page reads nothing")
}
