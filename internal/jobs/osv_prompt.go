// Prompt advisory matching: a package a sync first writes, or one whose
// advisories refresh_osv could not read in full, is checked within minutes,
// not at the next daily run. Until then the package reads "not yet checked"
// (osv.CheckReader), never a clean finding count of 0.
package jobs

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// advisoryMatchDelay gathers the new packages of a burst of syncs into one
// refresh_osv run: it is a singleton, so later inserts while one is
// scheduled are absorbed by it.
const advisoryMatchDelay = 5 * time.Minute

// osvIncompleteRetryAfter and osvIncompleteRetries bound the re-runs of a
// refresh that left packages unread: each re-run asks again only for what is
// still unstamped.
const (
	osvIncompleteRetryAfter = 30 * time.Minute
	osvIncompleteRetries    = 3
)

// newPackages reports whether this sweep wrote a package node the connector
// never had: one the advisory match has not seen.
func newPackages(assets []asset.Asset, changed map[string]bool, stored map[string]connector.StoredAssetHash) bool {
	for _, a := range assets {
		if a.Type != "package" || !changed[a.ID] {
			continue
		}
		if _, existed := stored[a.ID]; !existed {
			return true
		}
	}
	return false
}

// enqueueAdvisoryMatch schedules refresh_osv shortly after a sweep that wrote
// new packages. Best-effort: the daily run is the backstop, and until a run
// reaches them the packages read not yet checked.
func enqueueAdvisoryMatch(ctx context.Context, assets []asset.Asset, changed map[string]bool, stored map[string]connector.StoredAssetHash) {
	if !newPackages(assets, changed, stored) {
		return
	}
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return // no client (unit test)
	}
	if _, err := client.Insert(ctx, RefreshOSVArgs{}, &river.InsertOpts{ScheduledAt: time.Now().Add(advisoryMatchDelay)}); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("sync: could not schedule the advisory match for new packages; the daily run checks them")
	}
}

// osvRetryIncomplete snoozes a refresh whose advisory reads were incomplete
// for some packages, at most osvIncompleteRetries times: the stamped packages
// stay stamped, and the re-run asks only for the rest. A snooze does not use
// up an attempt, so job.Attempt counts the re-runs.
func osvRetryIncomplete(ctx context.Context, job *river.Job[RefreshOSVArgs], incomplete int) error {
	if incomplete == 0 || job == nil || job.JobRow == nil || job.Attempt > osvIncompleteRetries {
		return nil
	}
	log.FromContext(ctx).Info().Int("packages", incomplete).Dur("after", osvIncompleteRetryAfter).
		Msg("osv refresh: advisories of some packages were not read in full; asking again soon")
	return river.JobSnooze(osvIncompleteRetryAfter)
}
