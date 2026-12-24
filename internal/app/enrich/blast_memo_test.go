package enrich

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// walkCounter is a ClickHouse stand-in that counts its walks.
type walkCounter struct{ calls atomic.Int32 }

func (w *walkCounter) BlastRadius(_ context.Context, seedID string, _ int) (asset.BlastRadius, error) {
	w.calls.Add(1)
	return asset.BlastRadius{SeedID: seedID, Assets: []asset.Asset{{ID: seedID}, {ID: "a", AccountID: "1"}}}, nil
}

// The scoring source and the must-fix assessment size one finding's blast
// radius with one walk, and the next finding walks its own.
func TestEnrich_BlastRadiusWalksOncePerFinding(t *testing.T) {
	seed := asset.Asset{ID: "i-1", Type: "ec2_instance", LastSeen: time.Now()}
	ch := &walkCounter{}
	blast := BlastRadius{Provider: ch}
	svc := NewService(&fakeFindingWriter{}, &fakeSignalRepo{}, []Source{BaseSeverity{}, blast},
		WithSafetyProvider(fakeSafetyProvider{seed: seed}),
		WithMustFixProviders(fakeReach{hops: 1, ok: true}, blast),
	)
	for i := range 2 {
		f := finding.Finding{ID: fmt.Sprintf("f-%d", i), Source: "cspm", Type: "misconfiguration", Severity: finding.SeverityHigh,
			CheckID: "aws-ec2-x", ResourceType: "ec2_instance", ResourceID: "i-1"}
		_, err := svc.Enrich(context.Background(), f)
		require.NoError(t, err)
		assert.EqualValues(t, i+1, ch.calls.Load(), "one walk per finding, shared by scoring and must-fix")
	}
}

// The memo keeps a measured answer and an unwalkable one, never a walk cut off
// by its context, and nothing outside an enrichment is memoized.
func TestBlastMemo(t *testing.T) {
	calls := 0
	walk := func(ctx context.Context, _ string) (int, *BlastBreakdown, error) {
		calls++
		return calls, nil, ctx.Err()
	}
	ctx := withBlastMemo(context.Background())
	n, _, err := blastMemoFrom(ctx).count(ctx, "r", walk)
	require.NoError(t, err)
	n2, _, _ := blastMemoFrom(ctx).count(ctx, "r", walk)
	assert.Equal(t, n, n2, "the second reader reuses the walk")
	_, _, _ = blastMemoFrom(ctx).count(ctx, "other", walk)
	assert.Equal(t, 2, calls, "a different resource walks its own")

	cancelled, cancel := context.WithCancel(withBlastMemo(context.Background()))
	cancel()
	_, _, err = blastMemoFrom(cancelled).count(cancelled, "r", walk)
	require.ErrorIs(t, err, context.Canceled)
	_, _, _ = blastMemoFrom(cancelled).count(cancelled, "r", walk)
	assert.Equal(t, 4, calls, "a cancelled walk is not kept")

	// A deadline the driver reports as a socket timeout is still the
	// context's: the walk is not kept.
	ioTimeout := func(_ context.Context, _ string) (int, *BlastBreakdown, error) {
		calls++
		return 0, nil, errors.New("read tcp: i/o timeout")
	}
	expired, cancelExpired := context.WithTimeout(withBlastMemo(context.Background()), 0)
	defer cancelExpired()
	<-expired.Done()
	_, _, _ = blastMemoFrom(expired).count(expired, "r", ioTimeout)
	_, _, _ = blastMemoFrom(expired).count(expired, "r", ioTimeout)
	assert.Equal(t, 6, calls, "a walk whose context expired is not kept, whatever its error says")

	none := context.Background()
	_, _, _ = blastMemoFrom(none).count(none, "r", walk)
	_, _, _ = blastMemoFrom(none).count(none, "r", walk)
	assert.Equal(t, 8, calls, "no memo outside an enrichment")
}

// Each engine count handed to ClickHouse is reported with its reason.
func TestBlastRadius_FallbackIsReported(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("BlastRadiusCount: %w", ErrBlastSeedUnloaded), BlastFallbackSeedUnloaded},
		{errors.New("engine down"), BlastFallbackEngineError},
	}
	for _, c := range cases {
		var got []string
		b := BlastRadius{Sweep: coveredSweep{}, Counter: fakeCounter{err: c.err}, Provider: &walkCounter{}, Fallback: func(r string) { got = append(got, r) }}
		_, err := b.BlastRadiusCount(context.Background(), "r", 0)
		require.NoError(t, err)
		assert.Equal(t, []string{c.want}, got)
	}
	var got []string
	b := BlastRadius{Sweep: coveredSweep{}, Counter: fakeCounter{count: 2}, Fallback: func(r string) { got = append(got, r) }}
	_, err := b.BlastRadiusCount(context.Background(), "r", 0)
	require.NoError(t, err)
	assert.Empty(t, got, "an engine answer is no fallback")
}
