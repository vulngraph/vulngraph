package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
)

// fakeEscalationStore is fakeEdgeSetStore that also takes the edge write and
// can fail the stored-edge read.
type fakeEscalationStore struct {
	fakeEdgeSetStore
	written  []asset.Edge
	writeErr error
	readErr  error
}

func (f *fakeEscalationStore) IngestEdges(_ context.Context, edges []asset.Edge) error {
	if f.writeErr != nil {
		return f.writeErr
	}
	f.written = append(f.written, edges...)
	return nil
}

func (f *fakeEscalationStore) EdgesOutBatch(ctx context.Context, srcIDs []string, edgeType string) ([]asset.Edge, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	return f.fakeEdgeSetStore.EdgesOutBatch(ctx, srcIDs, edgeType)
}

func escalation(src, dst string) asset.Edge {
	return asset.Edge{SrcID: src, SrcType: "iam_role", DstID: dst, DstType: "iam_role", EdgeType: ciem.EscalationEdgeType,
		Properties: map[string]string{"rule": "aws-privesc-15"}}
}

func pairs(edges []asset.Edge) []string {
	out := make([]string, len(edges))
	for i, e := range edges {
		out[i] = e.SrcID + ">" + e.DstID
	}
	return out
}

// The serve task's can_escalate_to edge into a role whose trust now admits
// only the worker task stayed in the graph: sync never deletes an edge, so the
// refuted path lingered for the freshness window. A complete sweep retires the
// stored edges the analysis no longer builds out of a principal it evaluated
// in full; a principal it could not evaluate, an incomplete sweep, a failed
// write and a failed read of the stored edges retire nothing, and neither
// does an edge whose targets come off the sweep's EC2 instances.
func TestWriteEscalationEdges_RetiresRefutedEdges(t *testing.T) {
	input := []asset.Asset{
		{ID: "serve", Type: "iam_role"}, {ID: "worker", Type: "iam_role"},
		{ID: "read-only", Type: "iam_role"}, {ID: "admin", Type: "iam_role"}, {ID: "unread", Type: "iam_role"},
	}
	result := ciem.AnalysisResult{
		Paths: []ciem.PrivescResult{
			{SourcePrincipal: "worker", TargetPrincipals: []string{"read-only"}, Rule: ciem.PrivescRule{ID: "aws-privesc-15"}},
			{SourcePrincipal: "serve", TargetPrincipals: []string{"admin"}, Rule: ciem.PrivescRule{ID: "aws-privesc-15"}},
		},
		EdgeSources: []string{"serve", "worker"},
	}
	// An SSM escalation into an instance's role whose instance this sweep did
	// not resolve: a true edge the analysis could not rebuild, never refuted.
	ssm := escalation("serve", "instance-role")
	ssm.Properties["rule"] = "aws-privesc-19"
	stored := []asset.Edge{
		escalation("serve", "read-only"), // refuted: the trust admits only the worker
		escalation("serve", "admin"), escalation("worker", "read-only"),
		escalation("unread", "admin"), // its policies were not read: unknown, kept
		ssm,
	}
	start := time.Unix(1_700_000_000, 0)
	fresh := func() *fakeEscalationStore {
		return &fakeEscalationStore{fakeEdgeSetStore: fakeEdgeSetStore{stored: stored}}
	}

	store := fresh()
	writeEscalationEdges(t.Context(), store, "c1", input, result, true, start)
	require.ElementsMatch(t, []string{"worker>read-only", "serve>admin"}, pairs(store.written))
	require.Equal(t, []string{"serve>read-only"}, pairs(store.retired), "the instance-targeted edge is kept")
	require.Equal(t, start, store.before, "only versions older than this sweep are retired")

	incomplete := fresh()
	writeEscalationEdges(t.Context(), incomplete, "c1", input, result, false, start)
	require.Empty(t, incomplete.retired, "an incomplete sweep may have missed a grant: nothing is retired")

	failed := fresh()
	failed.writeErr = errors.New("ch down")
	writeEscalationEdges(t.Context(), failed, "c1", input, result, true, start)
	require.Empty(t, failed.retired, "a failed write retires nothing: the old edges are all the graph has")

	unread := fresh()
	unread.readErr = errors.New("ch down")
	writeEscalationEdges(t.Context(), unread, "c1", input, result, true, start)
	require.Empty(t, unread.retired, "stored edges that could not be read are not retired")

	none := fresh()
	writeEscalationEdges(t.Context(), none, "c1", input, ciem.AnalysisResult{EdgeSources: []string{"serve"}}, true, start)
	require.ElementsMatch(t, []string{"serve>read-only", "serve>admin"}, pairs(none.retired),
		"a principal with no path left has no escalation edge left, bar the instance-targeted one")
}

// A gap-only sweep (a region excluded as unreachable) reconciles assets like a
// complete one, but its CIEM input lacks that region's instances, so it
// retires no escalation edge; nor does a partial one.
func TestEscalationSetComplete(t *testing.T) {
	require.True(t, escalationSetComplete(false, coverageGap{}))
	require.False(t, escalationSetComplete(true, coverageGap{}))
	require.False(t, escalationSetComplete(false, coverageGap{regions: []string{"ap-east-1"}, only: true}), "gap-only")
	require.False(t, escalationSetComplete(true, coverageGap{regions: []string{"ap-east-1"}}))
}
