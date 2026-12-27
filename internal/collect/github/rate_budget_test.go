package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// countingBudget grants every call and counts the keys asked for.
type countingBudget struct {
	mu     sync.Mutex
	waits  map[string]int
	pauses map[string]time.Time
}

func (b *countingBudget) Wait(_ context.Context, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.waits[key]++
	return nil
}

func (b *countingBudget) Pause(_ context.Context, key string, until time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pauses[key] = until
}

// Every request of a sweep draws on its installation's shared budget, keyed
// by installation and resource, so the repository batches of a split sync
// keep together to the pace one sync keeps alone.
func TestSweepDrawsOnTheInstallationsSharedBudget(t *testing.T) {
	srv := fakeGitHub(t, 3)
	budget := &countingBudget{waits: map[string]int{}, pauses: map[string]time.Time{}}
	c := newTestCollector(srv)
	var sent atomic.Int64
	c.client.Transport = countRequests{base: c.client.Transport, n: &sent}
	_, err := c.Collect(collect.WithRateBudget(context.Background(), budget), validConfig(t))
	require.NoError(t, err)
	core := installationKey(srv.URL, "core")
	assert.Positive(t, budget.waits[core], "REST requests draw on the installation's core budget")
	drawn := 0
	for _, n := range budget.waits {
		drawn += n
	}
	assert.GreaterOrEqual(t, drawn, int(sent.Load()), "a request on the installation token went out without drawing on the shared budget")
	for key := range budget.waits {
		assert.True(t, strings.HasSuffix(key, "."+testInstallation+"/core") || strings.HasSuffix(key, "."+testInstallation+"/graphql"),
			"a request drew on another key: %s", key)
	}
}

// countRequests counts the requests that reach the server on the
// installation token. The App's own JWT calls (the token exchange, the App
// inventory) draw on the App's budget, not the installation token's.
type countRequests struct {
	base http.RoundTripper
	n    *atomic.Int64
}

func (c countRequests) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("Authorization") == "Bearer ghs_installation_token" {
		c.n.Add(1)
	}
	return c.base.RoundTrip(r)
}

// installationKey is sharedBudgetKey for testInstallation on baseURL.
func installationKey(baseURL, resource string) string {
	path := "/repos/o/r"
	if resource == resourceGraphQL {
		path = "/graphql"
	}
	req, _ := http.NewRequest(http.MethodGet, baseURL+path, nil)
	return sharedBudgetKey(withETagScope(context.Background(), baseURL, testInstallation), req)
}

// Two GitHub hosts whose installations share an id never share a budget, or
// each other's pauses; the key names no host.
func TestSharedBudgetKey_SeparatesHosts(t *testing.T) {
	a, b := installationKey("https://github.com", "core"), installationKey("https://ghes.example.internal/api/v3", "core")
	assert.NotEqual(t, a, b)
	assert.NotContains(t, b, "example", "the key carries a hash of the host, not its name")
	assert.NotEqual(t, a, installationKey("https://github.com", "graphql"), "REST and GraphQL are budgeted apart")
	assert.Empty(t, sharedBudgetKey(context.Background(), &http.Request{}), "outside a sweep there is no key")
}

// denyingBudget refuses every call, as a budget with no room before the
// deadline does.
type denyingBudget struct{ waits int }

func (b *denyingBudget) Wait(context.Context, string) error {
	b.waits++
	return collect.ErrRateBudget
}

func (b *denyingBudget) Pause(context.Context, string, time.Time) {}

// An SBOM API read draws on the installation's shared budget like every other
// request: a budget with no room fails it as rate limited before anything is
// sent.
func TestSBOMRequestDrawsOnTheSharedBudget(t *testing.T) {
	var sent atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	budget := &denyingBudget{}
	ctx := collect.WithRateBudget(withETagScope(context.Background(), srv.URL, testInstallation), budget)
	_, err := newTestCollector(srv).sbomRequest(ctx, srv.Client(), srv.URL+"/repos/o/r/dependency-graph/sbom", "ghs_token")
	var api *apiError
	require.ErrorAs(t, err, &api)
	assert.True(t, api.rateLimited)
	assert.Equal(t, 1, budget.waits)
	assert.Zero(t, sent.Load(), "a request went out without the budget's grant")
}

// A window nearly spent holds every batch off until it resets; one with room
// holds nothing.
func TestLowUntil(t *testing.T) {
	reset := time.Now().Add(10 * time.Minute)
	s := &tokenRateState{known: true, remaining: rateLimitThreshold - 1, resetAt: reset}
	until, low := s.lowUntil()
	assert.True(t, low)
	assert.Equal(t, reset, until)
	s.remaining = rateLimitThreshold
	_, low = s.lowUntil()
	assert.False(t, low)
	_, low = (&tokenRateState{}).lowUntil()
	assert.False(t, low, "an unseen window is not low")
}
