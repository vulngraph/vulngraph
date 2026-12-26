package jobs

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// singletonLanes are the lanes that run one job at a time across every
// process, not just per process (queueWorkerCounts is per client). Each is a
// whole-estate pass, or a lane whose kinds race each other when doubled: the
// correlate join, the re-enrichment coordinator, the dangling sweep, the
// adjudication and drift sweeps, the feed refreshes and ClickHouse
// compaction.
var singletonLanes = map[string]bool{
	queueCorrelate:  true,
	queueReenrich:   true,
	queueDangling:   true,
	queueAdjudicate: true,
	queueDrift:      true,
	queueFeeds:      true,
	queueMaintain:   true,
}

const (
	// laneLeaseTTL is how long a lease outlives its holder's last renewal: a
	// Spot-killed or partitioned holder frees its lane within this long.
	laneLeaseTTL = 2 * time.Minute
	// laneLeaseRenewEvery leaves three missed renewals before the lease lapses.
	laneLeaseRenewEvery = laneLeaseTTL / 4
	// laneLeaseBusySnooze is how long a job waits for a lane another process
	// holds. A snooze spends no attempt.
	laneLeaseBusySnooze = 30 * time.Second
	// laneLeaseReleaseTimeout bounds the release on a context detached from the
	// job's, which shutdown may have cancelled.
	laneLeaseReleaseTimeout = 5 * time.Second
)

// errLaneLeaseLost is the cause a leased job's context is cancelled with when
// its lease could not be renewed in time: another process may now hold it.
var errLaneLeaseLost = errors.New("jobs: lane lease lost")

// laneLeases is the lease store; laneLeaseRepo is the Postgres one.
type laneLeases interface {
	Acquire(ctx context.Context, lane, holder string, jobID int64, ttl time.Duration) (bool, error)
	Renew(ctx context.Context, lane, holder string, ttl time.Duration) (bool, error)
	Release(ctx context.Context, lane, holder string) error
}

// leaseMiddleware runs a job on a singleton lane only while it holds that
// lane's lease. A lane another process holds snoozes the job; a lease the
// holder cannot renew cancels its work, since another job may already have
// taken the lane over.
type leaseMiddleware struct {
	river.MiddlewareDefaults
	leases     laneLeases
	lanes      map[string]bool
	ttl        time.Duration
	renewEvery time.Duration
	busy       time.Duration
	// rescueAfter and kinds give an attempt's rescue horizon (rescueHorizon):
	// the lease is renewed no longer than that, so a holder whose job ignores
	// its cancellation lets the lane go instead of renewing it until the
	// process exits. A zero rescueAfter renews for as long as the job runs.
	rescueAfter time.Duration
	kinds       map[string]rescueRegistration
}

func newLeaseMiddleware(pool *pgxpool.Pool) *leaseMiddleware {
	return &leaseMiddleware{
		leases: &laneLeaseRepo{pool: pool}, lanes: singletonLanes,
		ttl: laneLeaseTTL, renewEvery: laneLeaseRenewEvery, busy: laneLeaseBusySnooze,
		rescueAfter: capacityRescueAfter, kinds: capacityJobKinds,
	}
}

func (m *leaseMiddleware) Work(ctx context.Context, job *rivertype.JobRow, inner func(context.Context) error) error {
	if !m.lanes[job.Queue] {
		return inner(ctx)
	}
	// A fresh holder per attempt: a retry of the same job never renews or
	// releases a lease an earlier attempt took.
	holder := strconv.FormatInt(job.ID, 10) + "/" + uuid.NewString()
	acquired, err := m.leases.Acquire(ctx, job.Queue, holder, job.ID, m.ttl)
	if err != nil {
		return fmt.Errorf("lane lease %s: %w", job.Queue, err)
	}
	if !acquired {
		log.FromContext(ctx).Debug().Str("lane", job.Queue).Int64("job_id", job.ID).Msg("lane lease held elsewhere; snoozing")
		return river.JobSnooze(m.busy)
	}
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), laneLeaseReleaseTimeout)
		defer cancel()
		if err := m.leases.Release(releaseCtx, job.Queue, holder); err != nil {
			// The lease lapses on its own within its TTL.
			log.FromContext(ctx).Warn().Err(err).Str("lane", job.Queue).Msg("lane lease release failed")
		}
	}()
	bounded := ctx
	if m.rescueAfter > 0 && job.AttemptedAt != nil {
		// River would rescue the attempt past this, and the capacity middleware
		// stops its work by then; a renewal past it holds the lane for a job
		// that should already have stopped.
		var stop context.CancelFunc
		bounded, stop = context.WithDeadline(ctx, attemptRescueDeadline(*job.AttemptedAt, rescueHorizon(m.rescueAfter, m.kinds[job.Kind])))
		defer stop()
	}
	work, cancel := context.WithCancelCause(bounded)
	defer cancel(nil)
	renewed := make(chan struct{})
	go func() {
		defer close(renewed)
		defer func() {
			if p := recover(); p != nil {
				log.FromContext(ctx).Error().Interface("panic", p).Str("lane", job.Queue).Msg("lane lease renewal panicked")
				cancel(errLaneLeaseLost)
			}
		}()
		m.renew(work, job.Queue, holder, cancel)
	}()
	err = inner(work)
	cancel(nil)
	<-renewed
	if errors.Is(context.Cause(work), errLaneLeaseLost) && err != nil {
		return fmt.Errorf("%w on %s: %w", errLaneLeaseLost, job.Queue, err)
	}
	return err
}

// renew extends the lease every renewEvery until work ends. A renewal that
// finds the lease gone cancels work at once; failed renewals cancel it only
// once the lease may have lapsed, so a short database blip does not.
func (m *leaseMiddleware) renew(work context.Context, lane, holder string, cancel context.CancelCauseFunc) {
	ticker := time.NewTicker(m.renewEvery)
	defer ticker.Stop()
	lastRenewed := time.Now()
	for {
		select {
		case <-work.Done():
			return
		case <-ticker.C:
		}
		held, err := m.leases.Renew(work, lane, holder, m.ttl)
		switch {
		case err == nil && held:
			lastRenewed = time.Now()
		case err == nil:
			cancel(errLaneLeaseLost)
			return
		case work.Err() != nil:
			return
		case time.Since(lastRenewed) >= m.ttl-m.renewEvery:
			log.FromContext(work).Error().Err(err).Str("lane", lane).Msg("lane lease renewal failing; stopping the job before the lease lapses")
			cancel(errLaneLeaseLost)
			return
		default:
			log.FromContext(work).Warn().Err(err).Str("lane", lane).Msg("lane lease renewal failed; retrying")
		}
	}
}

// laneLeaseRepo keeps the leases in Postgres (migration 00064), on the
// database clock so processes with skewed clocks agree on expiry.
type laneLeaseRepo struct{ pool *pgxpool.Pool }

func (r *laneLeaseRepo) Acquire(ctx context.Context, lane, holder string, jobID int64, ttl time.Duration) (bool, error) {
	n, err := sqlcgen.New(r.pool).AcquireLaneLease(ctx, sqlcgen.AcquireLaneLeaseParams{
		Lane: lane, Holder: holder, JobID: jobID, TtlSeconds: ttl.Seconds(),
	})
	if err != nil {
		return false, fmt.Errorf("laneLeaseRepo.Acquire: %w", err)
	}
	return n == 1, nil
}

func (r *laneLeaseRepo) Renew(ctx context.Context, lane, holder string, ttl time.Duration) (bool, error) {
	n, err := sqlcgen.New(r.pool).RenewLaneLease(ctx, sqlcgen.RenewLaneLeaseParams{
		Lane: lane, Holder: holder, TtlSeconds: ttl.Seconds(),
	})
	if err != nil {
		return false, fmt.Errorf("laneLeaseRepo.Renew: %w", err)
	}
	return n == 1, nil
}

func (r *laneLeaseRepo) Release(ctx context.Context, lane, holder string) error {
	if err := sqlcgen.New(r.pool).ReleaseLaneLease(ctx, sqlcgen.ReleaseLaneLeaseParams{Lane: lane, Holder: holder}); err != nil {
		return fmt.Errorf("laneLeaseRepo.Release: %w", err)
	}
	return nil
}
