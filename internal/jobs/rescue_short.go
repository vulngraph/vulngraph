package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// shortRescueKinds are the short-lane kinds rescued sooner than River's
// client-wide age (capacityRescueAfter, an hour). River rescues a running job
// only after max(client age, the kind's Timeout), so it cannot rescue one
// kind sooner than the rest; RunShortRescuer does, for these kinds only.
// Every other kind keeps River's age.
var shortRescueKinds = map[string]bool{
	enrichwork.EnrichBatchArgs{}.Kind():  true, // a 5-minute batch: rescued after 11 minutes
	enrichwork.RescoreBatchArgs{}.Kind(): true, // the same batch on the re-score lane
	SyncConnectorArgs{}.Kind():           true, // 40 minutes of execution: rescued after 46
	SyncScopeArgs{}.Kind():               true, // a 15-minute unit: rescued after 21, past its lease
}

// shortRescueAge is a short kind's rescue age: its execution budget, the
// admission slack the capacity middleware allows before it starts, and a
// minute for clocks and cooperative cancellation. The capacity middleware
// uses the same age as its horizon, so a live attempt has stopped (snoozed
// or been cancelled) before the age passes.
func shortRescueAge(execution time.Duration) time.Duration {
	if execution <= 0 {
		execution = river.JobTimeoutDefault
	}
	return execution + longJobAdmissionSlack + time.Minute
}

// shortRescueInterval is how often the short-lane rescuer looks. A killed
// attempt is retried within its rescue age plus this.
const shortRescueInterval = time.Minute

// shortRescueBatch bounds one read of running jobs.
const shortRescueBatch = 500

// stuckJobs is the part of River's driver the rescuer uses: River's own
// stuck-job read and rescue update, so the state change is exactly River's.
type stuckJobs interface {
	JobGetStuck(ctx context.Context, params *riverdriver.JobGetStuckParams) ([]*rivertype.JobRow, error)
	JobRescueMany(ctx context.Context, params *riverdriver.JobRescueManyParams) (*struct{}, error)
}

// RunShortRescuer rescues the short kinds' attempts left running by a process
// that died (a Spot reclaim, an OOM kill) every shortRescueInterval until ctx
// is cancelled. The River-electable process runs it. Two overlapping ones are
// harmless: the update applies only to a job still running past its age.
func RunShortRescuer(ctx context.Context, pool *pgxpool.Pool) {
	exec := riverpgxv5.New(pool).GetExecutor()
	ages := shortRescueAges()
	ticker := time.NewTicker(shortRescueInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rescued, err := rescueShortKinds(ctx, exec, ages, time.Now())
			if err != nil && ctx.Err() == nil {
				log.FromContext(ctx).Error().Err(err).Msg("short-lane rescuer: rescue failed")
			}
			if rescued > 0 {
				log.FromContext(ctx).Warn().Int("rescued", rescued).Msg("short-lane rescuer: rescued stuck jobs")
			}
		}
	}
}

// shortRescueAges is each short kind's rescue age, from its registration.
func shortRescueAges() map[string]time.Duration {
	out := map[string]time.Duration{}
	for kind, reg := range capacityJobKinds {
		if reg.rescueAge > 0 {
			out[kind] = reg.rescueAge
		}
	}
	return out
}

// rescueShortKinds rescues every running attempt of a kind in ages that was
// fetched longer than its age before now, as River's rescuer does: retryable
// with an attempt error while attempts remain, else discarded. A job someone
// asked to cancel is left to River's rescuer, which cancels it.
func rescueShortKinds(ctx context.Context, exec stuckJobs, ages map[string]time.Duration, now time.Time) (int, error) {
	rescued := 0
	retry := &river.DefaultClientRetryPolicy{}
	for kind, age := range ages {
		horizon := now.Add(-age)
		params := &riverdriver.JobRescueManyParams{StuckHorizon: horizon}
		var after int64
		for {
			jobs, err := exec.JobGetStuck(ctx, &riverdriver.JobGetStuckParams{AfterID: after, Max: shortRescueBatch, StuckHorizon: horizon})
			if err != nil {
				return rescued, fmt.Errorf("rescueShortKinds: read %s: %w", kind, err)
			}
			for _, job := range jobs {
				after = job.ID
				if job.Kind != kind || cancelAttempted(job) {
					continue
				}
				if err := addRescue(params, job, now, retry); err != nil {
					return rescued, fmt.Errorf("rescueShortKinds: %w", err)
				}
			}
			if len(jobs) < shortRescueBatch {
				break
			}
		}
		if len(params.ID) == 0 {
			continue
		}
		if _, err := exec.JobRescueMany(ctx, params); err != nil {
			return rescued, fmt.Errorf("rescueShortKinds: rescue %s: %w", kind, err)
		}
		rescued += len(params.ID)
	}
	return rescued, nil
}

func cancelAttempted(job *rivertype.JobRow) bool {
	var meta struct {
		CancelAttemptedAt *time.Time `json:"cancel_attempted_at"`
	}
	return json.Unmarshal(job.Metadata, &meta) == nil && meta.CancelAttemptedAt != nil
}

func addRescue(params *riverdriver.JobRescueManyParams, job *rivertype.JobRow, now time.Time, retry river.ClientRetryPolicy) error {
	attemptErr, err := json.Marshal(rivertype.AttemptError{
		At: now, Attempt: max(job.Attempt, 0), Error: "Stuck job rescued by the short-lane rescuer",
	})
	if err != nil {
		return fmt.Errorf("encode attempt error: %w", err)
	}
	params.ID = append(params.ID, job.ID)
	params.Error = append(params.Error, attemptErr)
	if job.Attempt < max(job.MaxAttempts, 0) {
		params.FinalizedAt = append(params.FinalizedAt, nil)
		params.ScheduledAt = append(params.ScheduledAt, retry.NextRetry(job))
		params.State = append(params.State, string(rivertype.JobStateRetryable))
		return nil
	}
	params.FinalizedAt = append(params.FinalizedAt, &now)
	params.ScheduledAt = append(params.ScheduledAt, job.ScheduledAt)
	params.State = append(params.State, string(rivertype.JobStateDiscarded))
	return nil
}
