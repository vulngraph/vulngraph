package github

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// rateLimitThreshold is how many remaining API calls trigger proactive
// throttling. GitHub's core limit is 5000/hour for authenticated requests;
// we start waiting when we're within 100 of the reset floor.
const rateLimitThreshold = 100

// errRateLimitWait means the rate-limit window resets after the job's context
// deadline: waiting is pointless (the 30-minute sync job would die mid-wait,
// as the reset can be up to an hour out), so callers get the error immediately
// and classify the work as rate-limit-skipped instead of blocking to death.
var errRateLimitWait = errors.New("github: rate limit window resets after deadline")

// A secondary rate limit is GitHub asking the client to slow down, with
// budget left: 429, or 403 carrying Retry-After. Unlike the primary limit it
// clears in seconds to minutes, so it is worth waiting out — within bounds.
//
// secondaryLimitDefaultWait is used when the response names no delay
// (GitHub: "wait at least one minute"). A variable so tests need not sleep.
var secondaryLimitDefaultWait = 60 * time.Second

// secondaryLimitMaxWait is the longest back-off a request will sit through. A
// longer Retry-After fails the request as rate limited instead: two such
// waits per request across eight concurrent repositories would otherwise
// consume the sync job's whole deadline.
const secondaryLimitMaxWait = 2 * time.Minute

// secondaryLimit reports whether resp is a secondary rate limit and how long
// it asks the client to stay away. A 403 with an exhausted budget is the
// primary limit (waitIfNeeded handles its reset). A 403 with budget left is a
// secondary limit when it carries Retry-After or says so in its body, which
// this reads; any other 403 is a permission answer, not a limit.
func secondaryLimit(resp *http.Response) (time.Duration, bool) {
	retryAfter := resp.Header.Get("Retry-After")
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
	case resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") != "0" &&
		(retryAfter != "" || saysSecondaryLimit(resp)):
	default:
		return 0, false
	}
	if seconds, err := strconv.Atoi(retryAfter); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second, true
	}
	return secondaryLimitDefaultWait, true
}

// saysSecondaryLimit reads the start of an error body for GitHub's
// secondary-limit message ("You have exceeded a secondary rate limit").
func saysSecondaryLimit(resp *http.Response) bool {
	return strings.Contains(strings.ToLower(peekBody(resp)), "secondary rate limit")
}

// peekBody returns the first 4 KiB of resp's body and leaves resp.Body
// readable from its start, so a caller can classify an error response by its
// message while a later reader still sees the whole body.
func peekBody(resp *http.Response) string {
	if resp.Body == nil {
		return ""
	}
	head, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
	return string(head)
}

// GitHub budgets REST ("core") and GraphQL separately, and names the budget a
// response drew on in X-RateLimit-Resource. One token has one state per
// resource, so a GraphQL answer never overwrites what is left of the REST
// budget, nor the other way round.
const (
	resourceCore    = "core"
	resourceGraphQL = "graphql"
)

// Secondary limits (docs.github.com, "Rate limits for the REST API"): at most
// 100 concurrent requests, and at most 900 points a minute against REST
// endpoints (a GET is one point). Requests on one token are kept well inside
// both: a bounded number in flight per resource, and REST requests started
// no closer together than 60s/restPacePerMinute. GraphQL queries are costlier
// to serve, so fewer of them run at once. Variables so tests need not pace.
var (
	restPacePerMinute = 840
	inFlightPerToken  = map[string]int{resourceCore: 24, resourceGraphQL: 4}
)

type noServerRetryKey struct{}

// withoutServerRetry marks ctx's requests as not to be retried on a 5xx: the
// caller handles it (reviewSplit halves a query GitHub timed out on).
func withoutServerRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, noServerRetryKey{}, true)
}

func serverRetry(ctx context.Context) bool {
	no, _ := ctx.Value(noServerRetryKey{}).(bool)
	return !no
}

// resourceOf is the budget req draws on.
func resourceOf(req *http.Request) string {
	if strings.HasSuffix(req.URL.Path, "/graphql") {
		return resourceGraphQL
	}
	return resourceCore
}

// tokenRateState tracks the current rate-limit window for one installation
// token's budget on one resource.
type tokenRateState struct {
	mu        sync.Mutex
	known     bool // false until the first X-RateLimit-Remaining header is seen
	remaining int
	// limit is the window's size (X-RateLimit-Limit); 0 until seen.
	limit   int
	resetAt time.Time
	// pausedUntil is the end of a secondary-limit back-off. It is shared by
	// every request on the token: the other readers must stay away too, not
	// each discover the limit with a request of their own.
	pausedUntil time.Time
	// slots bounds the requests in flight, and interval is the least time
	// between two request starts (nextStart is the earliest next one). A
	// state built without them (tests) bounds neither.
	slots     chan struct{}
	interval  time.Duration
	nextStart time.Time
}

// budget is the window as last seen: whether any response reported it, the
// requests left, and the window's size (0 when not reported). Like
// waitIfNeeded, it counts only a window whose reset is still ahead: once that
// has passed, what is left of the budget now is unreported.
func (s *tokenRateState) budget() (known bool, remaining, limit int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.known || !s.resetAt.After(time.Now()) {
		return false, 0, s.limit
	}
	return true, s.remaining, s.limit
}

// acquire waits for a request slot and the pace, and returns the release of
// the slot. It returns ctx's error when ctx ends first.
func (s *tokenRateState) acquire(ctx context.Context) (func(), error) {
	release := func() {}
	if s.slots != nil {
		select {
		case s.slots <- struct{}{}:
			release = func() { <-s.slots }
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if s.interval <= 0 {
		return release, nil
	}
	s.mu.Lock()
	start := time.Now()
	if s.nextStart.After(start) {
		start = s.nextStart
	}
	s.nextStart = start.Add(s.interval)
	s.mu.Unlock()
	if wait := time.Until(start); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			release()
			return nil, ctx.Err()
		}
	}
	return release, nil
}

// pause records a secondary-limit back-off ending at until.
func (s *tokenRateState) pause(until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if until.After(s.pausedUntil) {
		s.pausedUntil = until
	}
}

// update reads X-RateLimit-* headers from a response and records the new state.
// Call this after every GitHub API response regardless of status.
func (s *tokenRateState) update(resp *http.Response) {
	if resp == nil {
		return
	}
	remaining := resp.Header.Get("X-RateLimit-Remaining")
	reset := resp.Header.Get("X-RateLimit-Reset")
	if remaining == "" && reset == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, err := strconv.Atoi(remaining); err == nil {
		s.remaining = n
		s.known = true
	}
	if n, err := strconv.Atoi(resp.Header.Get("X-RateLimit-Limit")); err == nil && n > 0 {
		s.limit = n
	}
	if ts, err := strconv.ParseInt(reset, 10, 64); err == nil {
		s.resetAt = time.Unix(ts, 0)
	}
}

// waitIfNeeded blocks until the rate-limit window resets when the remaining
// budget is below the threshold, and until a secondary-limit back-off ends
// (pause); non-blocking while the limit is healthy or no
// response has been seen yet. remaining==0 is a genuinely exhausted budget —
// "no data yet" is tracked by known, not a zero sentinel (reading ==0 as "no
// data" would let exhausted syncs sail straight into 403s). When the reset lies beyond the
// context deadline it returns errRateLimitWait immediately instead of blocking
// until the deadline kills the job.
func (s *tokenRateState) waitIfNeeded(ctx context.Context) error {
	s.mu.Lock()
	known, remaining, resetAt, pausedUntil := s.known, s.remaining, s.resetAt, s.pausedUntil
	s.mu.Unlock()

	// A secondary-limit back-off applies whatever the budget says.
	wait := time.Until(pausedUntil)
	if known && remaining < rateLimitThreshold {
		// Below threshold — wait until the window resets, then add 1s of buffer.
		if reset := time.Until(resetAt) + time.Second; reset > wait {
			wait = reset
		}
	}
	if wait <= 0 {
		return nil
	}
	if deadline, ok := ctx.Deadline(); ok && time.Now().Add(wait).After(deadline) {
		return fmt.Errorf("reset in %s: %w", wait.Round(time.Second), errRateLimitWait)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}

// rateLimitStates is a global registry keyed by installation token (and, for
// any budget but core, the resource) so concurrent syncs for different
// connectors don't interfere with each other's tracking.
var rateLimitStates sync.Map // map[string]*tokenRateState

// getRateState is the token's REST (core) budget.
func getRateState(token string) *tokenRateState {
	return getRateStateFor(token, resourceCore)
}

func getRateStateFor(token, resource string) *tokenRateState {
	key := token
	if resource != resourceCore {
		key = token + "\x00" + resource
	}
	if v, ok := rateLimitStates.Load(key); ok {
		return v.(*tokenRateState)
	}
	s := &tokenRateState{} // known=false until the first response headers arrive
	if n := inFlightPerToken[resource]; n > 0 {
		s.slots = make(chan struct{}, n)
	}
	if resource == resourceCore && restPacePerMinute > 0 {
		s.interval = time.Minute / time.Duration(restPacePerMinute)
	}
	actual, _ := rateLimitStates.LoadOrStore(key, s)
	return actual.(*tokenRateState)
}

// knownRateState is the token's state for resource when a request has made
// one, without creating it.
func knownRateState(token, resource string) (*tokenRateState, bool) {
	key := token
	if resource != resourceCore {
		key = token + "\x00" + resource
	}
	v, ok := rateLimitStates.Load(key)
	if !ok {
		return nil, false
	}
	return v.(*tokenRateState), true
}

// updateRateState records resp's rate-limit headers on the budget they name,
// which is the request's own unless X-RateLimit-Resource says otherwise.
func updateRateState(token string, own *tokenRateState, resp *http.Response) {
	if resource := resp.Header.Get("X-RateLimit-Resource"); resource != "" && resource != resourceCore && resource != resourceGraphQL {
		return // search, code scanning upload, ...: a budget no reader here waits on
	} else if resource != "" {
		getRateStateFor(token, resource).update(resp)
		return
	}
	own.update(resp)
}
