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

type admissionPriorityKey struct{}

// WithAdmissionPriority lets a Graph phase that has nothing to serve go ahead
// of waiting Bulk phases, and of the work queued behind them. It never
// preempts work that is running, and it still waits for anything queued before
// the first Bulk phase. It has no effect on other classes.
func WithAdmissionPriority(ctx context.Context) context.Context {
	return context.WithValue(ctx, admissionPriorityKey{}, true)
}

// AdmissionPriority reports whether WithAdmissionPriority was applied to ctx.
func AdmissionPriority(ctx context.Context) bool {
	v, _ := ctx.Value(admissionPriorityKey{}).(bool)
	return v
}

// LatestStart returns the bound set by WithLatestStart, or the zero time.
func LatestStart(ctx context.Context) time.Time {
	t, _ := ctx.Value(latestStartKey{}).(time.Time)
	return t
}
