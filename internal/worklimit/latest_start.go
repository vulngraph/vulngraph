package worklimit

import (
	"context"
	"time"
)

type latestStartKey struct{}

// WithLatestStart bounds how long Run may wait for admission. It is for work
// that reaches the controller through a service entrypoint, where the caller
// cannot call RunBefore itself. Without it Run waits until its context ends.
func WithLatestStart(ctx context.Context, latestStart time.Time) context.Context {
	return context.WithValue(ctx, latestStartKey{}, latestStart)
}

// LatestStart returns the bound set by WithLatestStart, or the zero time.
func LatestStart(ctx context.Context) time.Time {
	t, _ := ctx.Value(latestStartKey{}).(time.Time)
	return t
}
