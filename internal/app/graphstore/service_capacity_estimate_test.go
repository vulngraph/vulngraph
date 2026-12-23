package graphstore

import (
	"context"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

func TestEstimateReplacementBytes(t *testing.T) {
	const cold = int64(1280 << 20)
	live := &graphSize{bytes: 400 << 20, sourceRows: 1000}
	cases := map[string]struct {
		live     *graphSize
		incoming int64
		want     int64
	}{
		"nothing published: the configured budget":      {nil, 1000, cold},
		"published but unmeasured: the budget, never 0": {&graphSize{bytes: 0, sourceRows: 1000}, 1000, cold},
		"built from no rows: no ratio to scale by":      {&graphSize{bytes: 4 << 20, sourceRows: 0}, 1000, cold},
		"same rows: the live size":                      {live, 1000, 400 << 20},
		"twice the rows: twice the size":                {live, 2000, 800 << 20},
		"half the rows: half the size":                  {live, 500, 200 << 20},
		"incoming rows unknown: the live size":          {live, 0, 400 << 20},
		"a tiny ratio still needs a byte":               {&graphSize{bytes: 1, sourceRows: 1 << 40}, 1, 1},
		"overflow saturates":                            {&graphSize{bytes: math.MaxInt64 / 2, sourceRows: 1}, 1 << 20, math.MaxInt64},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, estimateReplacementBytes(tc.live, tc.incoming, cold))
		})
	}
}

// headroomCapacity admits a replacement only when it fits in free bytes, as
// worklimit.Controller.CheckHeadroom does, and records what it was asked for.
type headroomCapacity struct {
	free  int64
	asked []int64
}

func (*headroomCapacity) Run(ctx context.Context, _ worklimit.Class, work func(context.Context) error) error {
	return work(ctx)
}

func (c *headroomCapacity) CheckHeadroom(_ context.Context, additional int64) error {
	c.asked = append(c.asked, additional)
	if additional > c.free {
		return worklimit.ErrDeferred
	}
	return nil
}

func (*headroomCapacity) Status() worklimit.Status { return worklimit.Status{} }

// Before a graph is published the check asks for GRAPH_MEMORY_MB; afterwards
// for the served graph's measured size scaled by the incoming rows, so the
// decision follows the real graph rather than the configured budget.
func TestReplacementHeadroomUsesTheMeasuredGraph(t *testing.T) {
	ctx := context.Background()
	const coldMB = 64
	svc, err := Open(coldMB, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	gate := &headroomCapacity{free: math.MaxInt64}
	svc.WithWorkCapacity(gate)

	assets, edges := boostFixture(10)
	rows := int64(len(assets) + len(edges))
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))
	require.Equal(t, []int64{coldMB << 20}, gate.asked, "the first build has nothing measured to scale")

	live := svc.liveSize.Load()
	require.NotNil(t, live)
	require.Equal(t, rows, live.sourceRows)
	require.Positive(t, live.bytes)
	require.Less(t, live.bytes, int64(coldMB<<20), "the fixture graph is far below the configured budget")

	cases := map[string]struct {
		free     int64
		incoming int64
		want     int64
		admitted bool
	}{
		"same graph, room for it":         {live.bytes, rows, live.bytes, true},
		"same graph, no room":             {live.bytes - 1, rows, live.bytes, false},
		"doubled graph, room for one":     {live.bytes, 2 * rows, 2 * live.bytes, false},
		"doubled graph, room for both":    {2 * live.bytes, 2 * rows, 2 * live.bytes, true},
		"room below the budget, measured": {coldMB<<20 - 1, rows, live.bytes, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			gate.free, gate.asked = tc.free, nil
			err := svc.replacementHeadroom(ctx, tc.incoming)
			require.Equal(t, []int64{tc.want}, gate.asked)
			if tc.admitted {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, worklimit.ErrDeferred)
			}
		})
	}
}

func TestReplacementEstimateFollowsTheLiveGraph(t *testing.T) {
	s := &Service{replacementBytes: 1280 << 20}
	require.Equal(t, int64(1280<<20), s.ReplacementEstimate(), "nothing published: the configured budget")
	s.liveSize.Store(&graphSize{bytes: 3000 << 20, sourceRows: 10})
	require.Equal(t, int64(3000<<20), s.ReplacementEstimate())
}
