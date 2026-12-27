// Package ratebudget is the provider rate budget every sync job shares
// (ADR 117): a token bucket per key, kept in Postgres so the scope jobs of one
// connector, on any worker, draw on one budget. Each process leases a few
// tokens at a time, so a call costs a Postgres round trip only once per lease.
package ratebudget

import (
	"math"
	"time"
)

// Limit is one key's budget: Rate calls a second on average, up to Burst at
// once.
type Limit struct {
	Rate  float64
	Burst float64
}

// State is one bucket: the tokens left as of RefilledAt, and the end of a
// pause every caller must sit out (zero when none).
type State struct {
	Tokens      float64
	RefilledAt  time.Time
	PausedUntil time.Time
}

// Spend refills s to now and takes up to want whole tokens from it. pause,
// when later than the bucket's own, extends the pause. It returns the new
// state, the tokens granted, and, when none were, how long until one is.
//
// A clock behind the bucket's (another worker's) refills nothing and never
// moves RefilledAt back, so skew between workers can only slow callers down.
// While a pause lasts nothing is granted, whatever the bucket holds.
func Spend(s State, lim Limit, want float64, pause, now time.Time) (next State, granted float64, wait time.Duration) {
	next = s
	if pause.After(next.PausedUntil) {
		next.PausedUntil = pause
	}
	if elapsed := now.Sub(next.RefilledAt); elapsed > 0 {
		next.Tokens = math.Min(lim.Burst, next.Tokens+elapsed.Seconds()*lim.Rate)
		next.RefilledAt = now
	}
	if now.Before(next.PausedUntil) {
		return next, 0, next.PausedUntil.Sub(now)
	}
	granted = math.Min(math.Floor(want), math.Floor(next.Tokens))
	if granted >= 1 {
		next.Tokens -= granted
		return next, granted, 0
	}
	if lim.Rate <= 0 {
		return next, 0, time.Hour
	}
	// Rounded up, and never below a millisecond: a float remainder just
	// under one token would otherwise round to no wait at all, and a caller
	// would spin without time passing.
	wait = time.Duration(math.Ceil((1 - next.Tokens) / lim.Rate * float64(time.Second)))
	return next, 0, max(wait, minWait)
}

// minWait is the shortest wait Spend names.
const minWait = time.Millisecond
