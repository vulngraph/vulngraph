package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func rateResp(remaining, reset string) *http.Response {
	h := http.Header{}
	if remaining != "" {
		h.Set("X-RateLimit-Remaining", remaining)
	}
	if reset != "" {
		h.Set("X-RateLimit-Reset", reset)
	}
	return &http.Response{Header: h}
}

func TestWaitIfNeeded_NoDataYetAllows(t *testing.T) {
	s := &tokenRateState{}
	require.NoError(t, s.waitIfNeeded(context.Background()))
}

func TestWaitIfNeeded_HealthyBudgetAllows(t *testing.T) {
	s := &tokenRateState{}
	s.update(rateResp("4900", ""))
	require.NoError(t, s.waitIfNeeded(context.Background()))
}

// remaining==0 is a genuinely exhausted budget, not the "no data yet"
// sentinel it used to be — with the reset already past, the request proceeds;
// with a future reset it must throttle (covered below via the deadline path).
func TestWaitIfNeeded_ExhaustedWithPastResetAllows(t *testing.T) {
	s := &tokenRateState{}
	s.update(rateResp("0", "1"))
	require.NoError(t, s.waitIfNeeded(context.Background()))
}

func TestWaitIfNeeded_ResetPastDeadlineFailsFast(t *testing.T) {
	s := &tokenRateState{}
	reset := time.Now().Add(45 * time.Minute)
	s.update(rateResp("0", ""))
	s.mu.Lock()
	s.resetAt = reset
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	err := s.waitIfNeeded(ctx)
	require.ErrorIs(t, err, errRateLimitWait)
	require.Less(t, time.Since(start), time.Second, "must fail immediately, not block until the deadline")
}

func TestWaitIfNeeded_WaitsUntilShortReset(t *testing.T) {
	s := &tokenRateState{}
	s.update(rateResp("50", ""))
	s.mu.Lock()
	s.resetAt = time.Now().Add(50 * time.Millisecond)
	s.mu.Unlock()

	start := time.Now()
	require.NoError(t, s.waitIfNeeded(context.Background()))
	require.GreaterOrEqual(t, time.Since(start), 50*time.Millisecond)
}

func TestUpdate_ParsesHeaders(t *testing.T) {
	s := &tokenRateState{}
	require.False(t, s.known)
	s.update(rateResp("42", "1767225600"))
	require.True(t, s.known)
	require.Equal(t, 42, s.remaining)
	require.Equal(t, time.Unix(1767225600, 0), s.resetAt)
}

func TestWaitIfNeeded_SecondaryLimitPauseIsSharedAndBounded(t *testing.T) {
	s := &tokenRateState{}
	s.update(rateResp("4900", ""))
	s.pause(time.Now().Add(60 * time.Millisecond))
	s.pause(time.Now().Add(10 * time.Millisecond)) // a shorter back-off must not shorten a longer one

	start := time.Now()
	require.NoError(t, s.waitIfNeeded(context.Background()), "a healthy budget does not excuse a request from the back-off")
	require.GreaterOrEqual(t, time.Since(start), 50*time.Millisecond)
	require.NoError(t, s.waitIfNeeded(context.Background()), "an elapsed back-off no longer blocks")

	s.pause(time.Now().Add(time.Hour))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start = time.Now()
	require.ErrorIs(t, s.waitIfNeeded(ctx), errRateLimitWait)
	require.Less(t, time.Since(start), time.Second, "a back-off past the deadline fails at once")
}

// doJSONAgainst sends one GET through doJSON to a server answering with
// respond, and returns how many requests the server saw and the error.
func doJSONAgainst(t *testing.T, respond func(attempt int, w http.ResponseWriter)) (int, error) {
	t.Helper()
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		respond(attempts, w)
	}))
	defer srv.Close()
	c := newTestCollector(srv)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+t.Name())
	var out map[string]any
	err = c.doJSON(req, http.StatusOK, &out)
	return attempts, err
}

func TestDoJSON_SecondaryRateLimit(t *testing.T) {
	saved := secondaryLimitDefaultWait
	secondaryLimitDefaultWait = 10 * time.Millisecond
	t.Cleanup(func() { secondaryLimitDefaultWait = saved })
	ok := func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{}`)) }
	secondary := func(status int, retryAfter, body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.Header().Set("X-RateLimit-Remaining", "4000")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	const message = `{"message":"You have exceeded a secondary rate limit. Please wait a few minutes before you try again."}`

	for name, tc := range map[string]struct {
		limited      func(http.ResponseWriter)
		clearsAfter  int // the server answers 200 from this attempt on; 0 never
		wantAttempts int
		wantLimited  bool
	}{
		"403 with Retry-After is retried":               {secondary(http.StatusForbidden, "0", ""), 2, 2, false},
		"403 naming the secondary limit is retried":     {secondary(http.StatusForbidden, "", message), 3, 3, false},
		"429 is retried":                                {secondary(http.StatusTooManyRequests, "0", ""), 2, 2, false},
		"a limit that never clears stops at 3 attempts": {secondary(http.StatusForbidden, "0", ""), 0, 3, true},
		"a Retry-After past the bound is not slept":     {secondary(http.StatusForbidden, "3600", ""), 0, 1, true},
		"429 with a Retry-After past the bound":         {secondary(http.StatusTooManyRequests, "3600", ""), 0, 1, true},
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			attempts, err := doJSONAgainst(t, func(attempt int, w http.ResponseWriter) {
				if tc.clearsAfter != 0 && attempt >= tc.clearsAfter {
					ok(w)
					return
				}
				tc.limited(w)
			})

			require.Less(t, time.Since(start), 5*time.Second, "no wait may exceed the bound")
			require.Equal(t, tc.wantAttempts, attempts)
			if !tc.wantLimited {
				require.NoError(t, err)
				return
			}
			var apiErr *apiError
			require.ErrorAs(t, err, &apiErr)
			require.True(t, apiErr.rateLimited, "an exhausted retry budget must read as rate limited, never as a permission or licensing answer")
		})
	}
}

// A 403 with no limit signal is a permission answer and must not be retried
// or classified as a rate limit: GHAS tells "not enabled" from "starved" by it.
func TestDoJSON_PlainForbiddenIsNotARateLimit(t *testing.T) {
	attempts, err := doJSONAgainst(t, func(_ int, w http.ResponseWriter) {
		w.Header().Set("X-RateLimit-Remaining", "4000")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
	})

	require.Equal(t, 1, attempts)
	var apiErr *apiError
	require.ErrorAs(t, err, &apiErr)
	require.False(t, apiErr.rateLimited)
}
