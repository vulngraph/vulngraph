package enrichwork

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// lanePending answers PendingEnrichmentLanePriority from the rows pending in
// one shard: the most urgent priority inside the asked range, or 0.
type lanePending struct {
	priorities []int16
	asked      [][2]int16
}

func (p *lanePending) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	panic("lane decisions only read")
}

func (p *lanePending) Query(context.Context, string, ...any) (pgx.Rows, error) {
	panic("lane decisions only read")
}

func (p *lanePending) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	lowest, highest := args[1].(int16), args[2].(int16)
	p.asked = append(p.asked, [2]int16{lowest, highest})
	var best int16
	for _, pr := range p.priorities {
		if pr >= lowest && pr <= highest && (best == 0 || pr < best) {
			best = pr
		}
	}
	return lanePriorityRow(best)
}

type lanePriorityRow int16

func (r lanePriorityRow) Scan(dest ...any) error {
	*dest[0].(*int16) = int16(r)
	return nil
}

// Each batch job judges only its own lane: a shard holding only the other
// lane's rows is done for it, its successor wakes its own kind at the most
// urgent priority its lane holds, and a restart wakes each lane with rows.
func TestLaneDecisionsReadOnlyTheirLane(t *testing.T) {
	ctx := t.Context()
	waveOnly := &lanePending{priorities: []int16{4, RescorePriority}}
	q := sqlcgen.New(waveOnly)

	done, err := laneDone(ctx, q, 3, FreshLane)
	require.NoError(t, err)
	require.True(t, done, "wave rows do not hold the enrich job open")
	done, err = laneDone(ctx, q, 3, RescoreLane)
	require.NoError(t, err)
	require.False(t, done)

	wake, err := laneSuccessor(ctx, q, 3, FreshLane)
	require.NoError(t, err)
	require.Empty(t, wake, "the enrich lane has nothing left to hand on")
	wake, err = laneSuccessor(ctx, q, 3, RescoreLane)
	require.NoError(t, err)
	require.Len(t, wake, 1)
	require.Equal(t, RescoreBatchArgs{Shard: 3}, wake[0].Args)
	require.Equal(t, RescorePriority, wake[0].InsertOpts.Priority, "the successor runs at its lane's most urgent row")

	both := &lanePending{priorities: []int16{2, 4}}
	wake, err = shardWakeups(ctx, sqlcgen.New(both), 9)
	require.NoError(t, err)
	require.Len(t, wake, 2)
	require.Equal(t, EnrichBatchArgs{Shard: 9}, wake[0].Args)
	require.Equal(t, 2, wake[0].InsertOpts.Priority)
	require.Equal(t, RescoreBatchArgs{Shard: 9}, wake[1].Args)
	require.Equal(t, 4, wake[1].InsertOpts.Priority)
	require.Equal(t, [][2]int16{{1, RescorePriority - 1}, {RescorePriority, 4}}, both.asked, "each lane reads its own priority range")

	wake, err = shardWakeups(ctx, sqlcgen.New(&lanePending{priorities: []int16{1}}), 9)
	require.NoError(t, err)
	require.Len(t, wake, 1, "a lane with nothing pending is not woken")
	require.Equal(t, EnrichBatchArgs{Shard: 9}, wake[0].Args)
}
