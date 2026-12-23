package worklimit

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A full slot pool at its configured cap is queueing, not throttling: the
// live worker said "throttled: adaptive concurrency limit" at 119 MB of 4 GB
// with nothing deferred. Only a limit tuned below the cap holds work back.
func TestSlotsFullAtTheCapAreBusyNotThrottled(t *testing.T) {
	for name, tc := range map[string]struct {
		class      Class
		tuneTo     func(c *Controller)
		wantState  string
		wantReason string
	}{
		"sync slots full at the cap": {
			class: Sync, tuneTo: func(*Controller) {}, wantState: "busy", wantReason: "every sync slot is in use",
		},
		"enrich slots full at the cap": {
			class: Enrich, tuneTo: func(*Controller) {}, wantState: "busy", wantReason: "every enrich slot is in use",
		},
		"decide shares the enrich cap": {
			class: Decide, tuneTo: func(*Controller) {}, wantState: "busy", wantReason: "every decide slot is in use",
		},
		"sync limit tuned below the cap": {
			class: Sync, tuneTo: func(c *Controller) { c.status.SyncConcurrency = c.capSync - 1 },
			wantState: "throttled", wantReason: "adaptive concurrency limit",
		},
		"enrich limit tuned below the cap": {
			class: Enrich, tuneTo: func(c *Controller) { c.status.EnrichConcurrency = c.capEnrich - 1 },
			wantState: "throttled", wantReason: "adaptive concurrency limit",
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, sample := ampleController(t)
			tc.tuneTo(c)
			limit := c.status.EnrichConcurrency
			if tc.class == Sync {
				limit = c.status.SyncConcurrency
			}
			for range limit {
				defer admit(t, c, tc.class, queued(t, c, tc.class))()
			}
			waiter := queued(t, c, tc.class)
			d := refuse(t, c, tc.class, waiter)
			require.Contains(t, d.reason, tc.wantReason)
			require.True(t, d.waitForSlot, "a full pool waits in process either way")

			require.Equal(t, tc.wantState, c.Status().State, "straight after the refusal")
			sample.At = sample.At.Add(time.Second)
			c.Refresh()
			s := c.Status()
			require.Equal(t, tc.wantState, s.State, "and after the next sample")
			require.Equal(t, 1, s.Waiting, "the waiting admission is visible")
			require.Zero(t, s.Deferred, "waiting in process is not a deferral")
		})
	}
}

// busy lasts as long as work keeps waiting for a slot, then reads ready again.
func TestBusyClearsOnceNothingWaitsForASlot(t *testing.T) {
	c, sample := ampleController(t)
	for range c.status.SyncConcurrency {
		defer admit(t, c, Sync, queued(t, c, Sync))()
	}
	refuse(t, c, Sync, queued(t, c, Sync))
	require.Equal(t, "busy", c.Status().State)
	require.True(t, c.Status().LimitedSince.IsZero(), "busy is not a limited period")

	sample.At = sample.At.Add(RetryAfter + time.Second)
	c.Refresh()
	require.Equal(t, "ready", c.Status().State)
}
