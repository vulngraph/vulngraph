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

// fakeEscalationStore is fakeEdgeSetStore that also takes the edge write.
type fakeEscalationStore struct {
	fakeEdgeSetStore
	written  []asset.Edge
	writeErr error
}

func (f *fakeEscalationStore) IngestEdges(_ context.Context, edges []asset.Edge) error {
	if f.writeErr != nil {
		return f.writeErr
	}
	f.written = append(f.written, edges...)
	return nil
}

func escalation(src, dst string) asset.Edge {
	return asset.Edge{SrcID: src, SrcType: "iam_role", DstID: dst, DstType: "iam_role", EdgeType: ciem.EscalationEdgeType}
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
// in full; a principal it could not evaluate, a partial sweep and a failed
// write retire nothing.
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
	stored := []asset.Edge{
		escalation("serve", "read-only"), // refuted: the trust admits only the worker
		escalation("serve", "admin"), escalation("worker", "read-only"),
		escalation("unread", "admin"), // its policies were not read: unknown, kept
	}
	start := time.Unix(1_700_000_000, 0)

	store := &fakeEscalationStore{fakeEdgeSetStore: fakeEdgeSetStore{stored: stored}}
	writeEscalationEdges(t.Context(), store, "c1", input, result, false, start)
	require.ElementsMatch(t, []string{"worker>read-only", "serve>admin"}, pairs(store.written))
	require.Equal(t, []asset.Edge{escalation("serve", "read-only")}, store.retired)
	require.Equal(t, start, store.before, "only versions older than this sweep are retired")

	partial := &fakeEscalationStore{fakeEdgeSetStore: fakeEdgeSetStore{stored: stored}}
	writeEscalationEdges(t.Context(), partial, "c1", input, result, true, start)
	require.Empty(t, partial.retired, "a partial sweep may have missed a grant: nothing is retired")

	failed := &fakeEscalationStore{fakeEdgeSetStore: fakeEdgeSetStore{stored: stored}, writeErr: errors.New("ch down")}
	writeEscalationEdges(t.Context(), failed, "c1", input, result, false, start)
	require.Empty(t, failed.retired, "a failed write retires nothing: the old edges are all the graph has")

	none := &fakeEscalationStore{fakeEdgeSetStore: fakeEdgeSetStore{stored: stored}}
	writeEscalationEdges(t.Context(), none, "c1", input, ciem.AnalysisResult{EdgeSources: []string{"serve"}}, false, start)
	require.ElementsMatch(t, []asset.Edge{escalation("serve", "read-only"), escalation("serve", "admin")}, none.retired,
		"a principal with no path left has no escalation edge left")
}
