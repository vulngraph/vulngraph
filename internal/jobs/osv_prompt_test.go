package jobs

import (
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// A sweep that wrote a package the connector never had asks for an advisory
// match; one that only re-wrote known packages, or wrote other types, does not.
func TestNewPackages(t *testing.T) {
	assets := []asset.Asset{{ID: "pkg:npm/vite@8.0.16", Type: "package"}, {ID: "example-org/repo", Type: "github_repo"}}
	changed := map[string]bool{"pkg:npm/vite@8.0.16": true, "example-org/repo": true}
	assert.True(t, newPackages(assets, changed, map[string]connector.StoredAssetHash{}))
	assert.False(t, newPackages(assets, changed, map[string]connector.StoredAssetHash{"pkg:npm/vite@8.0.16": {Hash: "h"}}))
	assert.True(t, newPackages(assets, changed, map[string]connector.StoredAssetHash{"pkg:npm/vite@8.0.16": {}}),
		"a row a failed sync recorded with no content hash is still a new package")
	assert.False(t, newPackages(assets, map[string]bool{"example-org/repo": true}, nil))
}

// A refresh that left advisories unread is asked again soon, a bounded number
// of times, rather than at the next daily run.
func TestOSVRetryIncomplete(t *testing.T) {
	job := func(attempt int) *river.Job[RefreshOSVArgs] {
		return &river.Job[RefreshOSVArgs]{JobRow: &rivertype.JobRow{Attempt: attempt}}
	}
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, osvRetryIncomplete(t.Context(), job(1), 4), &snooze)
	assert.Equal(t, osvIncompleteRetryAfter, snooze.Duration)
	require.ErrorAs(t, osvRetryIncomplete(t.Context(), job(osvIncompleteRetries), 4), &snooze)
	assert.NoError(t, osvRetryIncomplete(t.Context(), job(osvIncompleteRetries+1), 4))
	assert.NoError(t, osvRetryIncomplete(t.Context(), job(1), 0))
	assert.NoError(t, osvRetryIncomplete(t.Context(), nil, 4))
}

// A follow-up for new packages is not absorbed by a refresh already running:
// it is unique per period and by its args, not by state alone, and at most
// one is queued per period.
func TestPromptOpts_QueueAFollowUpBesideARunningRefresh(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	opts := promptOpts(now)
	assert.Equal(t, now.Add(advisoryMatchDelay), opts.ScheduledAt)
	assert.True(t, opts.UniqueOpts.ByArgs, "the periodic refresh (no prompt arg) does not absorb it")
	assert.Equal(t, advisoryMatchDelay, opts.UniqueOpts.ByPeriod, "one follow-up per period")
	assert.False(t, RefreshOSVArgs{}.InsertOpts().UniqueOpts.ByArgs, "the periodic refresh stays one at a time by kind")
}
