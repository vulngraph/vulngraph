package collect

import (
	"context"
	"errors"
	"time"
)

// RateBudget is a provider's rate budget shared by every sync job that reads
// one account, on every worker (ADR 117): N parallel scope jobs draw on one
// budget instead of each pacing itself as if it were alone. The sync puts one
// on the collection's context; a collector draws on it before each call and
// reports a throttle answer to it, so every other caller of that key backs
// off too. Keys are "<provider>/<account>/<api>[/<region>]".
type RateBudget interface {
	// Wait returns once key's budget grants one call, or ctx's error, or an
	// error wrapping ErrRateBudget when the budget will not grant one before
	// ctx's deadline.
	Wait(ctx context.Context, key string) error
	// Pause holds every caller of key off until until: the provider throttled
	// a call, or its rate-limit window resets then.
	Pause(ctx context.Context, key string, until time.Time)
}

// ErrRateBudget is a call the shared rate budget could not grant before the
// collection's deadline. A collector reports it like a throttle: the read is
// not complete, and a budget alone explains why.
var ErrRateBudget = errors.New("collect: the shared rate budget has no room before the deadline")

type rateBudgetKey struct{}

// WithRateBudget puts b on ctx for the collection under it.
func WithRateBudget(ctx context.Context, b RateBudget) context.Context {
	if b == nil {
		return ctx
	}
	return context.WithValue(ctx, rateBudgetKey{}, b)
}

// WaitRateBudget waits for key's budget on ctx; without one it returns at
// once (a collector called outside a sync, a test).
func WaitRateBudget(ctx context.Context, key string) error {
	if b, ok := ctx.Value(rateBudgetKey{}).(RateBudget); ok {
		return b.Wait(ctx, key)
	}
	return nil
}

// PauseRateBudget reports a throttle or a rate-limit reset to ctx's budget.
func PauseRateBudget(ctx context.Context, key string, until time.Time) {
	if b, ok := ctx.Value(rateBudgetKey{}).(RateBudget); ok {
		b.Pause(ctx, key, until)
	}
}
