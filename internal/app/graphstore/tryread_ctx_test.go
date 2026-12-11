package graphstore

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TryRead runs on the caller's ctx: a caller that has gone away runs nothing,
// and a query its ctx stopped mid-read is reported, never returned as a result.
func TestTryReadHonoursTheCallerContext(t *testing.T) {
	eng, err := openNative(64, 1)
	require.NoError(t, err)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	ran := false
	err = eng.TryRead(cancelled, time.Second, func(GraphQuerier) error { ran = true; return nil })
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, ran, "a cancelled caller must not take a read slot")

	mid, stop := context.WithCancel(context.Background())
	err = eng.TryRead(mid, time.Second, func(GraphQuerier) error { stop(); return nil })
	require.ErrorIs(t, err, context.Canceled, "a read its ctx stopped is not a result")

	require.NoError(t, eng.TryRead(context.Background(), time.Second, func(GraphQuerier) error { return nil }))
}

// TryNodeSignals passes its ctx to the read: a cancelled lookup errors and is
// not cached as "unknown", so the next live lookup still sees the real node.
func TestTryNodeSignalsHonoursTheCallerContext(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets, edges := reachFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, nil))
	svc.nodeSignalsCache.Clear()

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	sig, err := svc.TryNodeSignals(cancelled, "lb-a")
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, ReachUnknown, sig.InternetHops, "a lookup that did not run is unknown, never a measurement")
	_, cached := svc.nodeSignalsCache.Load("lb-a")
	require.False(t, cached)

	sig, err = svc.TryNodeSignals(ctx, "lb-a")
	require.NoError(t, err)
	require.True(t, sig.Exposed)
}
