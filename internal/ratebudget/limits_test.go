package ratebudget

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A bucket a float remainder short of one token names a real wait: a zero
// one would have its caller spin on the store without time passing.
func TestSpend_NeverNamesAZeroWait(t *testing.T) {
	now := time.Now()
	for _, tokens := range []float64{0.9999999999999, 0.5, 0} {
		_, granted, wait := Spend(State{Tokens: tokens, RefilledAt: now}, awsIAM, 3, time.Time{}, now)
		assert.Zero(t, granted)
		assert.GreaterOrEqual(t, wait, time.Millisecond, "tokens %v", tokens)
	}
}

// A key with no budget is never paced and never costs a store round trip.
func TestLimiter_UnbudgetedKeyIsNotPaced(t *testing.T) {
	clock := newFakeClock()
	start := clock.Now()
	store := newMemStore()
	store.fail = true
	l := NewWithClock(store, clock)
	key := "aws/123456789012/S3/eu-west-1"
	for range 1000 {
		require.NoError(t, l.Wait(context.Background(), key))
	}
	l.Pause(context.Background(), key, clock.Now().Add(time.Hour))
	require.NoError(t, l.Wait(context.Background(), key))
	assert.Equal(t, start, clock.Now(), "an unbudgeted call waited")
	assert.Empty(t, store.buckets)
}
