package github

import (
	"context"
	"strings"
	"sync"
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
	_, err := newTestCollector(srv).Collect(collect.WithRateBudget(context.Background(), budget), validConfig(t))
	require.NoError(t, err)
	assert.Positive(t, budget.waits["github/"+testInstallation+"/core"], "REST requests draw on the installation's core budget")
	for key := range budget.waits {
		assert.True(t, strings.HasPrefix(key, "github/"+testInstallation+"/"), "a request drew on another key: %s", key)
	}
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
