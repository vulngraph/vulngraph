package github

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// sharedBudgetKey is the shared rate budget (collect.RateBudget) req's call
// draws on: one per GitHub host, installation token and resource, since the
// repository batches of a split sync all use the installation's token. The
// host is a short hash, so two GitHub Enterprise Server hosts (or one and
// github.com) whose installations share an id never share a pause, and no
// host name is stored. "" outside a sweep.
func sharedBudgetKey(ctx context.Context, req *http.Request) string {
	baseURL, installation, ok := strings.Cut(etagScopeOf(ctx), "\x00")
	if !ok || installation == "" {
		return ""
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(baseURL))
	return fmt.Sprintf("github/%08x.%s/%s", h.Sum32(), installation, resourceOf(req))
}

// waitSharedBudget waits for key's shared budget. A budget with no room
// before the deadline fails the call as rate limited, which the sweep
// reports as a budget it ran out of, never as a clean read.
func waitSharedBudget(ctx context.Context, key string) error {
	if key == "" {
		return nil
	}
	err := collect.WaitRateBudget(ctx, key)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, collect.ErrRateBudget):
		countLimited(ctx)
		return fmt.Errorf("doJSON: shared rate budget: %w", &apiError{status: http.StatusTooManyRequests, rateLimited: true})
	default:
		return fmt.Errorf("doJSON: shared rate budget: %w", err)
	}
}

// shareRateState tells the shared budget what a response said about the
// token: a primary window nearly spent holds every batch off until it resets.
func shareRateState(ctx context.Context, key string, rs *tokenRateState) {
	if key == "" {
		return
	}
	if until, low := rs.lowUntil(); low {
		collect.PauseRateBudget(ctx, key, until)
	}
}

// lowUntil reports whether the window as last seen is below
// rateLimitThreshold, and when it resets.
func (s *tokenRateState) lowUntil() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.known || s.remaining >= rateLimitThreshold || !s.resetAt.After(time.Now()) {
		return time.Time{}, false
	}
	return s.resetAt, true
}
