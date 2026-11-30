package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

func TestEnrichmentAdmissionKeepsCommittedPrefixUnderPressure(t *testing.T) {
	const total = 1300
	checkpoint := 0
	var admitted []string
	input := func(i int) (enrichwork.Input, bool) {
		return enrichwork.Input{ID: fmt.Sprint(i), Source: "fixture"}, i%3 == 0
	}
	err := admitEnrichmentKeys(t.Context(), total, input, func(end int, inputs []enrichwork.Input) error {
		if end > 512 {
			return fmt.Errorf("hot shard: %w", enrichwork.ErrFull)
		}
		checkpoint = end
		for _, row := range inputs {
			admitted = append(admitted, row.ID)
		}
		return nil
	})
	require.ErrorIs(t, err, enrichwork.ErrFull)
	require.Equal(t, 512, checkpoint, "failed admission cannot move past the committed raw key")
	// A recreated producer resumes only at the durable prefix after pressure clears.
	start := checkpoint
	require.NoError(t, admitEnrichmentKeys(t.Context(), total-start, func(i int) (enrichwork.Input, bool) {
		return input(start + i)
	}, func(end int, inputs []enrichwork.Input) error {
		checkpoint = start + end
		for _, row := range inputs {
			admitted = append(admitted, row.ID)
		}
		return nil
	}))
	require.Equal(t, total, checkpoint)
	var expected []string
	for i := range total {
		if row, wanted := input(i); wanted {
			expected = append(expected, row.ID)
		}
	}
	require.Equal(t, expected, admitted, "no skipped or duplicate committed finding")
}

func TestEnrichmentAdmissionBoundsBytesAndKeepsRawCursor(t *testing.T) {
	const total = 2301
	var expected, got []string
	input := func(i int) (enrichwork.Input, bool) {
		return enrichwork.Input{ID: fmt.Sprintf("%01024d", i), Source: strings.Repeat("s", 1024)}, i%5 != 0
	}
	for i := range total {
		if row, wanted := input(i); wanted {
			expected = append(expected, row.ID)
		}
	}
	checkpoint := 0
	require.NoError(t, admitEnrichmentKeys(t.Context(), total, input, func(end int, inputs []enrichwork.Input) error {
		require.Greater(t, end, checkpoint)
		require.LessOrEqual(t, len(inputs), enrichwork.MaxRequestRows)
		bytes := 0
		for _, row := range inputs {
			bytes += len(row.ID) + len(row.Source)
			got = append(got, row.ID)
		}
		require.LessOrEqual(t, bytes, enrichwork.MaxRequestBytes)
		checkpoint = end
		return nil
	}))
	require.Equal(t, total, checkpoint, "ineligible tail keys are still enumerated")
	require.Equal(t, expected, got)
}

func TestEnrichmentAdmissionDoesNotRetryOtherErrorsOrCancellation(t *testing.T) {
	input := func(i int) (enrichwork.Input, bool) { return enrichwork.Input{ID: fmt.Sprint(i)}, true }
	failure := errors.New("database unavailable")
	calls := 0
	err := admitEnrichmentKeys(t.Context(), 2048, input, func(_ int, _ []enrichwork.Input) error {
		calls++
		return failure
	})
	require.ErrorIs(t, err, failure)
	require.Equal(t, 1, calls)
	ctx, cancel := context.WithCancel(t.Context())
	calls = 0
	err = admitEnrichmentKeys(ctx, 2048, input, func(end int, inputs []enrichwork.Input) error {
		calls++
		require.Equal(t, 1024, end)
		require.Len(t, inputs, 1024, "distributed admission does not use the hydrated page limit")
		cancel()
		return nil
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, calls)
}

func TestEnrichmentAdmissionEmptyPageAndOversizedInput(t *testing.T) {
	calls := 0
	commit := func(end int, inputs []enrichwork.Input) error {
		calls++
		require.Equal(t, 1024, end)
		require.Empty(t, inputs)
		return nil
	}
	require.NoError(t, admitEnrichmentKeys(t.Context(), 1024, func(int) (enrichwork.Input, bool) {
		return enrichwork.Input{}, false
	}, commit))
	require.Equal(t, 1, calls)
	require.ErrorContains(t, admitEnrichmentKeys(t.Context(), 1, func(int) (enrichwork.Input, bool) {
		return enrichwork.Input{ID: "x", Source: strings.Repeat("s", enrichwork.MaxRequestBytes)}, true
	}, commit), "exceeds 1 MiB")
	require.Equal(t, 1, calls)
}
