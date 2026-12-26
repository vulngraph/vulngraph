package explore

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// cutRepo answers every Neighbors call with one edge and truncated=true, as an
// engine that hit its own bound does.
type cutRepo struct{ edgeListRepo }

func (r cutRepo) Neighbors(ctx context.Context, ids, et []string, dir Direction) ([]Edge, []Node, bool, error) {
	edges, nodes, _, err := r.edgeListRepo.Neighbors(ctx, ids, et, dir)
	return edges, nodes, true, err
}

func TestRunAndExpand_PropagateEngineTruncation(t *testing.T) {
	repo := cutRepo{edgeListRepo{
		seeds: []Node{{ID: "a"}},
		edges: []Edge{{SrcID: "a", DstID: "b", EdgeType: "has_role"}},
	}}
	svc := NewService(repo)

	res, err := svc.Run(context.Background(), GraphQuerySpec{
		Seed:     NodeMatch{IDs: []string{"a"}},
		Traverse: []Traverse{{Direction: DirectionOut, MaxHops: 1}},
	})
	require.NoError(t, err)
	require.True(t, res.Truncated, "a truncated hop must mark the whole result truncated")

	res, err = svc.ExpandNode(context.Background(), "a", nil, DirectionOut)
	require.NoError(t, err)
	require.True(t, res.Truncated)
}

// The seed read is capped at max_nodes. A seed-only spec that filled the cap
// (500 of 2027 instances) reported truncated:false, so a count read off it
// looked complete.
func TestRun_SeedListAtTheCapIsTruncated(t *testing.T) {
	seedsOf := func(n int) []Node {
		out := make([]Node, n)
		for i := range out {
			out[i] = Node{ID: fmt.Sprintf("i-%d", i), Type: "ec2_instance"}
		}
		return out
	}
	for _, tc := range []struct {
		name          string
		seeds, max    int
		wantTruncated bool
	}{
		{"under the cap", 9, 10, false},
		{"at the cap", 10, 10, true},
		{"default cap filled", defaultMaxNodes, 0, true},
		{"one seed", 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService(&fakeRepo{seeds: seedsOf(tc.seeds)})
			res, err := svc.Run(context.Background(), GraphQuerySpec{
				Seed: NodeMatch{Types: []string{"ec2_instance"}}, MaxNodes: tc.max,
			})
			require.NoError(t, err)
			require.Len(t, res.Nodes, tc.seeds)
			require.Equal(t, tc.wantTruncated, res.Truncated)
		})
	}
}

// Two nodes joined by several edge types are several edges; grouping the
// ClickHouse read by (src, dst) alone kept one arbitrary type.
func TestCHEdgeQueriesKeepEveryEdgeType(t *testing.T) {
	for _, q := range []string{edgesOut, edgesIn} {
		require.Contains(t, strings.Join(strings.Fields(q), " "), "GROUP BY src_id, dst_id, edge_type")
	}
}
