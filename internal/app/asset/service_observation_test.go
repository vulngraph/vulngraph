package asset

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type projectedObservationRepo struct {
	*fakeRepo
	dates   map[string]time.Time
	err     error
	lookups int
}

type batchedObservationRepo struct {
	*fakeRepo
	read func(context.Context, []string) (map[string]time.Time, error)
}

func (r *batchedObservationRepo) FirstObservationsByIDs(ctx context.Context, ids []string) (map[string]time.Time, error) {
	return r.read(ctx, ids)
}

func TestProjectedObservationBatchingAndFailureIsolation(t *testing.T) {
	old := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	now := old.Add(24 * time.Hour)
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("lookup_failure_%v", fail), func(t *testing.T) {
			const n = 10001
			rows := make([]Asset, n)
			for i := range rows {
				rows[i] = Asset{ID: fmt.Sprintf("id-%d", i), DiscoveredAt: now}
			}
			var calls []int
			r := &batchedObservationRepo{fakeRepo: newFakeRepo()}
			r.read = func(_ context.Context, ids []string) (map[string]time.Time, error) {
				calls = append(calls, len(ids))
				if fail && (len(ids) > pinFirstDiscoveredAtChunkSize || ids[0] == "id-0") {
					return nil, errors.New("failed history read")
				}
				dates := make(map[string]time.Time, len(ids))
				for _, id := range ids {
					dates[id] = old
				}
				return dates, nil
			}
			require.NoError(t, NewService(r).IngestAssets(t.Context(), rows))
			require.Len(t, r.assets, n)
			if fail {
				require.Len(t, calls, 22)
				for _, count := range calls[1:] {
					require.LessOrEqual(t, count, pinFirstDiscoveredAtChunkSize)
				}
			} else {
				require.Equal(t, []int{10000, 1}, calls)
			}
			for i, row := range rows {
				if fail && i < pinFirstDiscoveredAtChunkSize {
					require.True(t, row.FirstDiscoveredAt.IsZero(), "only the original failed small chunk uses the existing floor")
				} else {
					require.Equal(t, old, row.FirstDiscoveredAt)
				}
				require.Equal(t, now, row.DiscoveredAt)
			}
		})
	}
	t.Run("canceled large read never falls back or writes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		calls := 0
		r := &batchedObservationRepo{fakeRepo: newFakeRepo()}
		r.read = func(context.Context, []string) (map[string]time.Time, error) {
			calls++
			cancel()
			return nil, ctx.Err()
		}
		err := NewService(r).IngestAssets(ctx, make([]Asset, observationHistoryBatchRows))
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, 1, calls)
		require.Empty(t, r.assets)
	})
}

func TestObservationHistoryBatchesBoundRowsAndNativeBytes(t *testing.T) {
	for _, width := range []int{4, 4096} {
		n := 10137
		if width > 4 {
			n = 601
		}
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf("%d-%s", i, strings.Repeat("'\\", width/2))
		}
		ids = append(ids, ids...)
		batches, err := observationHistoryBatches(ids)
		require.NoError(t, err)
		if width == 4 {
			require.Len(t, batches, 2, "narrow IDs should not fall back to 500-row SQL batches")
		} else {
			require.Len(t, batches, 3, "long IDs are split by the raw byte budget")
		}
		seen := make(map[string]bool)
		for _, batch := range batches {
			require.LessOrEqual(t, len(batch), observationHistoryBatchRows)
			bytes := 0
			for _, id := range batch {
				require.False(t, seen[id])
				seen[id] = true
				bytes += len(id)
			}
			require.LessOrEqual(t, bytes, 1<<20)
		}
		require.Len(t, seen, n)
	}
	ids := make([]string, 501)
	ids[500] = strings.Repeat("x", (32<<10)+1)
	_, err := observationHistoryBatches(ids)
	require.Error(t, err)
}

func (r *projectedObservationRepo) FirstObservationsByIDs(context.Context, []string) (map[string]time.Time, error) {
	r.lookups++
	return r.dates, r.err
}
func (r *projectedObservationRepo) ByIDs(context.Context, []string) ([]Asset, error) {
	return nil, errors.New("unexpected full-row observation lookup")
}

func TestObservationProjectionPreservesHistoryAndErrors(t *testing.T) {
	old := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	t.Run("preserve earliest date and incoming fields", func(t *testing.T) {
		for _, incoming := range []time.Time{old.Add(time.Hour), old.Add(-time.Hour)} {
			repo := &projectedObservationRepo{fakeRepo: newFakeRepo(), dates: map[string]time.Time{"existing": old}}
			require.NoError(t, NewService(repo).IngestAssets(t.Context(), []Asset{{ID: "existing", DiscoveredAt: incoming}}))
			require.Equal(t, earliest(old, incoming), repo.assets["existing"].FirstDiscoveredAt)
			require.Equal(t, 1, repo.lookups)
		}
	})
	t.Run("lookup error preserves existing policy", func(t *testing.T) {
		failure := errors.New("history unavailable")
		repo := &projectedObservationRepo{fakeRepo: newFakeRepo(), err: failure}
		err := NewService(repo).IngestAssets(t.Context(), []Asset{{ID: "existing", DiscoveredAt: old}})
		require.NoError(t, err, "retain the asset history lookup's existing best-effort policy")
		require.Len(t, repo.assets, 1)
		require.Equal(t, 1, repo.lookups)
	})
}
