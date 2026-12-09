package agentidentity

import (
	"context"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// failureAuditsPerWindow bounds the exchange_failed rows one identity can
	// have written per window. Anyone who knows an identity's (issuer,
	// audience, subject) can send a token for it with a bad signature, so
	// without a bound they write audit rows at the rate limit.
	failureAuditsPerWindow = 10
	failureAuditWindow     = time.Minute
	maxThrottleEntries     = 1024
)

// failureThrottle admits at most failureAuditsPerWindow audit rows per
// identity per window, in memory (so per process). Failures over the limit are
// counted, and the count rides on the identity's next audited row.
type failureThrottle struct {
	mu      sync.Mutex
	entries map[string]*throttleEntry
}

type throttleEntry struct {
	start      time.Time
	audited    int
	suppressed int
}

func newFailureThrottle() failureThrottle {
	return failureThrottle{entries: map[string]*throttleEntry{}}
}

// admit reports whether a row may be written for id now, and how many failures
// since the last written row were suppressed (to put on this one).
func (t *failureThrottle) admit(id string, now time.Time) (admitted bool, suppressed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[id]
	switch {
	case !ok:
		t.evictIfFull(now)
		t.entries[id] = &throttleEntry{start: now, audited: 1}
		return true, 0
	case now.Sub(e.start) >= failureAuditWindow:
		carried := e.suppressed
		*e = throttleEntry{start: now, audited: 1}
		return true, carried
	case e.audited < failureAuditsPerWindow:
		e.audited++
		return true, 0
	}
	e.suppressed++
	return false, 0
}

// evictIfFull drops entries whose window has passed with nothing suppressed,
// then, if the map is still full, an arbitrary one. Called with mu held.
func (t *failureThrottle) evictIfFull(now time.Time) {
	if len(t.entries) < maxThrottleEntries {
		return
	}
	for id, e := range t.entries {
		if now.Sub(e.start) >= failureAuditWindow && e.suppressed == 0 {
			delete(t.entries, id)
		}
	}
	for id := range t.entries {
		if len(t.entries) < maxThrottleEntries {
			return
		}
		delete(t.entries, id)
	}
}

// auditFailure writes the exchange_failed row of a registered identity unless
// the identity is over its budget, in which case the failure is only counted.
func (s *Service) auditFailure(ctx context.Context, identityID, issuer, reason string) {
	admitted, suppressed := s.failures.admit(identityID, s.now())
	if !admitted {
		log.FromContext(ctx).Warn().Str("identity_id", identityID).Str("reason", reason).
			Msg("agent token exchange failure not audited: over the per-identity audit budget")
		return
	}
	details := map[string]any{"issuer": issuer, "reason": reason}
	if suppressed > 0 {
		details["suppressed_failures"] = suppressed
	}
	s.record(ctx, AuditActionExchangeFailed, identityID, details)
}
