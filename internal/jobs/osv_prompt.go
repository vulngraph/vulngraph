// Prompt advisory matching: a package a sync first writes, or one whose
// advisories refresh_osv could not read in full, is checked within minutes,
// not at the next daily run. Until then the package reads "not yet checked"
// (osv.CheckReader), never a clean finding count of 0.
package jobs

import (
	"context"
	"fmt"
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
	if _, err := client.Insert(ctx, RefreshOSVArgs{Prompt: true}, promptOpts(time.Now())); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("sync: could not schedule the advisory match for new packages; the daily run checks them")
	}
}

// promptOpts schedules a prompt follow-up advisoryMatchDelay out, unique per
// advisoryMatchDelay period rather than while any run is queued or running:
// the periodic refresh's uniqueness ignores the args, so a periodic run in
// progress would otherwise absorb a follow-up for packages written after it
// listed the inventory. At most one follow-up per period is queued.
func promptOpts(now time.Time) *river.InsertOpts {
	return &river.InsertOpts{
		ScheduledAt: now.Add(advisoryMatchDelay),
		UniqueOpts:  river.UniqueOpts{ByArgs: true, ByPeriod: advisoryMatchDelay, ByState: uniqueStates},
	}
}

// osvRunLock serializes refresh_osv runs: a prompt follow-up and the periodic
// refresh may both be queued, and two full passes at once would double the
// OSV and ClickHouse load for the same answer.
const osvRunLock = "refresh_osv"

// osvBusyRetryAfter and osvBusyRetries bound how long a refresh waits for one
// in progress: past that it gives up, and the run in progress or the next
// periodic run reads the inventory again.
const (
	osvBusyRetryAfter = time.Minute
	osvBusyRetries    = 30
)

// serialize takes the refresh's session lock for the run and returns its
// release. A run in progress snoozes this one (nil release with the snooze),
// at most osvBusyRetries times (then nil, nil: nothing to do). Without a pool
// (unit tests) nothing is locked.
func (w *OSVWorker) serialize(ctx context.Context, job *river.Job[RefreshOSVArgs]) (func(), error) {
	if w.pool == nil {
		return func() {}, nil
	}
	conn, err := w.pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("serialize: %w", err)
	}
	var got bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock(hashtextextended($1, 0))", osvRunLock).Scan(&got); err != nil {
		conn.Release()
		return nil, fmt.Errorf("serialize: %w", err)
	}
	if !got {
		conn.Release()
		if job != nil && job.JobRow != nil && job.Attempt > osvBusyRetries {
			log.FromContext(ctx).Info().Msg("osv refresh: another run kept the lock; giving up, the run in progress reads the inventory")
			return nil, nil
		}
		return nil, river.JobSnooze(osvBusyRetryAfter)
	}
	return func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx, "SELECT pg_advisory_unlock(hashtextextended($1, 0))", osvRunLock); err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("osv refresh: unlock failed; the session lock ends with the connection")
			_ = conn.Conn().Close(unlockCtx)
		}
		conn.Release()
	}, nil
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
