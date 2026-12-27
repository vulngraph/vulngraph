package ratebudget

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestSpend(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	lim := Limit{Rate: 10, Burst: 20}
	tests := []struct {
		name        string
		state       State
		want        float64
		pause, now  time.Time
		granted     float64
		wait        time.Duration
		tokensAfter float64
	}{
		{name: "full bucket grants what is asked", state: State{Tokens: 20, RefilledAt: t0}, want: 5, now: t0, granted: 5, tokensAfter: 15},
		{name: "grants no more than it holds", state: State{Tokens: 3.5, RefilledAt: t0}, want: 5, now: t0, granted: 3, tokensAfter: 0.5},
		{name: "empty bucket says when the next token comes", state: State{Tokens: 0.5, RefilledAt: t0}, want: 1, now: t0, wait: 50 * time.Millisecond, tokensAfter: 0.5},
		{name: "refills at the rate", state: State{Tokens: 0, RefilledAt: t0}, want: 4, now: t0.Add(300 * time.Millisecond), granted: 3, tokensAfter: 0},
		{name: "refill is capped at the burst", state: State{Tokens: 0, RefilledAt: t0}, want: 100, now: t0.Add(time.Hour), granted: 20, tokensAfter: 0},
		{name: "a clock behind the bucket refills nothing", state: State{Tokens: 1, RefilledAt: t0}, want: 2, now: t0.Add(-time.Minute), granted: 1, tokensAfter: 0},
		{name: "a pause grants nothing however full", state: State{Tokens: 20, RefilledAt: t0, PausedUntil: t0.Add(3 * time.Second)}, want: 1, now: t0, wait: 3 * time.Second, tokensAfter: 20},
		{name: "a new pause takes effect at once", state: State{Tokens: 20, RefilledAt: t0}, want: 1, pause: t0.Add(time.Second), now: t0, wait: time.Second, tokensAfter: 20},
		{name: "an earlier pause does not shorten a later one", state: State{Tokens: 20, RefilledAt: t0, PausedUntil: t0.Add(5 * time.Second)}, want: 1, pause: t0.Add(time.Second), now: t0, wait: 5 * time.Second, tokensAfter: 20},
		{name: "a pause that has passed grants again", state: State{Tokens: 20, RefilledAt: t0, PausedUntil: t0.Add(-time.Second)}, want: 1, now: t0, granted: 1, tokensAfter: 19},
		{name: "a fractional ask grants whole tokens only", state: State{Tokens: 20, RefilledAt: t0}, want: 0.5, now: t0, wait: 0, tokensAfter: 20},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			next, granted, wait := Spend(tc.state, lim, tc.want, tc.pause, tc.now)
			assert.Equal(t, tc.granted, granted)
			if tc.granted == 0 && tc.want >= 1 {
				assert.Equal(t, tc.wait, wait)
			}
			assert.InDelta(t, tc.tokensAfter, next.Tokens, 1e-9)
			assert.False(t, next.RefilledAt.Before(tc.state.RefilledAt), "RefilledAt never moves back")
		})
	}
}

// Only an API two scope jobs share is paced: a regional API is read by one
// unit alone, and pacing it could only make that unit slower than today.
func TestLimitFor(t *testing.T) {
	lim, ok := LimitFor("aws/123456789012/IAM/us-east-1")
	assert.True(t, ok)
	assert.Equal(t, awsIAM, lim)
	assert.GreaterOrEqual(t, lim.Burst, leaseSize(lim), "a lease never exceeds what a bucket can hold")
	for key, want := range map[string]Limit{"github/42/core": githubREST, "github/42/graphql": githubGraphQL} {
		lim, ok := LimitFor(key)
		assert.True(t, ok, key)
		assert.Equal(t, want, lim)
		assert.GreaterOrEqual(t, lim.Burst, leaseSize(lim))
	}
	for _, key := range []string{"aws/123456789012/EC2/eu-west-1", "aws/123456789012/S3/eu-west-1", "github/42/other", "oci/t/compute"} {
		_, ok := LimitFor(key)
		assert.False(t, ok, "%s is paced", key)
	}
}
