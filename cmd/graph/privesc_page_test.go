package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/jobs"
)

// idSignalGraph answers the ids in sigs and reports every other id as a node
// it cannot place, as nodeSignalByID does for a package.
type idSignalGraph struct {
	sigs map[string]graphstore.NodeSignals
}

func (g idSignalGraph) Ready() bool { return true }

func (g idSignalGraph) TryNodeSignals(_ context.Context, id string) (graphstore.NodeSignals, error) {
	if s, ok := g.sigs[id]; ok {
		return s, nil
	}
	return graphstore.NodeSignals{InternetHops: graphstore.ReachUnknown}, nil
}

func privescFindings() []finding.Finding {
	return []finding.Finding{
		{Type: finding.PrivescType, ResourceID: "pkg-1"},
		{Type: finding.PrivescType, ResourceID: "pkg-1"},
		{Type: "vulnerability", ResourceID: "pkg-1"},
		{Type: finding.PrivescType, ResourceID: "pkg-2", ResolvedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
	}
}

// An enrich page reads the privesc counts of the resources the graph does not
// answer once, and every finding on them answers from that read.
func TestPreloadPrivescPage_OneReadPerPage(t *testing.T) {
	counter := &stubFindingsFallback{findings: privescFindings()}
	g := &engineGraphCtx{
		graph:            idSignalGraph{sigs: map[string]graphstore.NodeSignals{"role-1": {PrivescCount: 4, InternetHops: 1}}},
		findingsFallback: counter,
	}
	var _ jobs.PrivescPagePreloader = g
	var _ jobs.PrivescPagePreloader = remoteGraphCtx{engineGraphCtx: g}

	ctx := g.PreloadPrivescPage(context.Background(), []string{"pkg-1", "role-1", "pkg-2"})
	require.Equal(t, [][]string{{"pkg-1", "pkg-2"}}, counter.calls, "one read, only for what the graph cannot answer")

	cases := []struct {
		resource, want string
	}{
		{"pkg-1", "2-3"},
		{"pkg-1", "2-3"},
		{"pkg-2", "0"}, // its only privesc finding is resolved
		{"role-1", "4+"},
	}
	for _, c := range cases {
		got, err := g.PrivescBucket(ctx, c.resource)
		require.NoError(t, err)
		require.Equal(t, c.want, got, c.resource)
	}
	require.Len(t, counter.calls, 1, "findings on the page read nothing more")

	got, err := g.PrivescBucket(ctx, "pkg-3")
	require.NoError(t, err)
	require.Equal(t, "0", got)
	require.Equal(t, []string{"pkg-3"}, counter.calls[1], "a resource off the page reads alone")
}

// A failed page read answers every resource it covered as unmeasured (an
// error the fingerprint carries forward), never as zero privesc findings.
func TestPreloadPrivescPage_FailedReadIsUnmeasured(t *testing.T) {
	counter := &stubFindingsFallback{err: errors.New("clickhouse unavailable")}
	g := &engineGraphCtx{graph: idSignalGraph{}, findingsFallback: counter}
	ctx := g.PreloadPrivescPage(context.Background(), []string{"pkg-1"})

	got, err := g.PrivescBucket(ctx, "pkg-1")
	require.Error(t, err)
	require.Empty(t, got)
	require.Len(t, counter.calls, 1, "the failure is the page's answer, not retried per finding")
}

// Without a graph engine every page resource is ClickHouse's, read once.
func TestGraphCtxSvc_PreloadsWholePage(t *testing.T) {
	counter := &stubFindingsFallback{findings: privescFindings()}
	g := &graphCtxSvc{findings: counter}
	ctx := g.PreloadPrivescPage(context.Background(), []string{"pkg-1", "pkg-2"})
	for range 3 {
		got, err := g.PrivescBucket(ctx, "pkg-1")
		require.NoError(t, err)
		require.Equal(t, "2-3", got)
	}
	require.Equal(t, [][]string{{"pkg-1", "pkg-2"}}, counter.calls)

	require.Equal(t, context.Background(), g.PreloadPrivescPage(context.Background(), nil), "an empty page reads nothing")
	require.Len(t, counter.calls, 1)
}
