package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/reason"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// DecideArgs runs the reason→gate→decide pipeline for one finding. Finding is
// the enqueue-time snapshot; the worker decides on the row it re-reads when
// the job runs (RespondWorker.current), never on this snapshot.
//
// FindingID is the uniqueness key. Hashing the whole Finding made the key
// change with every score or timestamp refresh, so the same finding could be
// decided twice concurrently. MarshalJSON fills it from Finding.ID, so callers
// need not set it.
//
// PendingThreat decides a threat detection its detector has resolved
// (archived or expired) whose decision still awaits a governor: the review
// queue keeps such a card until a verdict (govern.stillAsks), and a stale one
// cannot be approved until it is decided again.
type DecideArgs struct {
	FindingID     string          `json:"finding_id" river:"unique"`
	Finding       finding.Finding `json:"finding"`
	PendingThreat bool            `json:"pending_threat,omitempty"`
}

func (DecideArgs) Kind() string { return "decide" }

// MarshalJSON defaults FindingID to Finding.ID. River builds the unique key
// from the encoded args, so an unset FindingID would otherwise collapse every
// decide onto one key.
func (a DecideArgs) MarshalJSON() ([]byte, error) {
	type plain DecideArgs
	if a.FindingID == "" {
		a.FindingID = a.Finding.ID
	}
	b, err := json.Marshal(plain(a))
	if err != nil {
		return nil, fmt.Errorf("DecideArgs.MarshalJSON: %w", err)
	}
	return b, nil
}

// InsertOpts keeps decides on the respond queue and unique per finding while
// queued/running, so a finding is never reasoned about twice concurrently.
func (DecideArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:      queueRespond,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: uniqueStates},
	}
}

// decider is the slice of the respond service the worker needs (narrow consumer
// interface so Work is unit-testable; *respond.Service satisfies it).
type decider interface {
	Decide(ctx context.Context, f finding.Finding) (respond.Decision, error)
}

// RespondWorker decides on a finding via the respond service. findings and
// suppress re-read the finding when the job runs: the queued snapshot can be
// days old, and a fresher enqueue is deduplicated onto it.
type RespondWorker struct {
	river.WorkerDefaults[DecideArgs]
	respond  decider
	findings FindingFetcher
	suppress SuppressionChecker
}

// decideFindings and decideSuppressions keep a nil service a nil interface,
// so the wired check in current sees it instead of calling through a typed nil.
func decideFindings(s *finding.Service) FindingFetcher {
	if s == nil {
		return nil
	}
	return s
}

func decideSuppressions(s *suppress.Service) SuppressionChecker {
	if s == nil {
		return nil
	}
	return s
}

// Timeout overrides River's 1-minute default. Decide chains the graph engine BFS + a
// ClickHouse ContextPack + an LLM call, which on a cold graph or CH contention
// runs well past a minute; the default caused spurious mid-decision timeouts.
func (RespondWorker) Timeout(_ *river.Job[DecideArgs]) time.Duration {
	return 10 * time.Minute
}

func (w *RespondWorker) Work(ctx context.Context, job *river.Job[DecideArgs]) error {
	// An alert-only runtime sensor finding is never decided on (ADR 103).
	if job.Args.Finding.AlertOnly() {
		return river.JobCancel(fmt.Errorf("Work: %s: %w", job.Args.Finding.ID, respond.ErrAlertOnly))
	}
	f, skip, err := w.current(ctx, job.Args.Finding.ID, job.Args.PendingThreat)
	if err != nil {
		return fmt.Errorf("Work: %w", err)
	}
	if skip != "" {
		log.FromContext(ctx).Info().Str("finding_id", f.ID).Uint8("score", f.Score).Str("reason", skip).
			Msg("decide cancelled: the finding no longer qualifies for a decision")
		return river.JobCancel(fmt.Errorf("Work: %s: %s", f.ID, skip))
	}
	d, err := w.respond.Decide(ctx, f)
	if errors.Is(err, reason.ErrNotConfigured) {
		// Without an LLM no decision is made or recorded, so the finding stays
		// undecided. Retrying cannot help; the next enrichment of the finding
		// (on change, or the freshness backstop) enqueues a new decide once an
		// LLM is configured.
		return river.JobCancel(fmt.Errorf("Work: %s: %w", job.Args.Finding.ID, err))
	}
	if errors.Is(err, reason.ErrUnusablePlan) {
		// The model answered twice without a usable plan. Retrying spends two
		// more LLM calls per attempt on the same prompt; no decision is
		// recorded, and the next enrichment of the finding decides it again.
		log.FromContext(ctx).Warn().Err(err).Str("finding_id", job.Args.Finding.ID).
			Msg("decide: the model returned no usable plan twice; no decision recorded")
		return river.JobCancel(fmt.Errorf("Work: %s: %w", job.Args.Finding.ID, err))
	}
	if err != nil {
		return fmt.Errorf("Work: %w", err)
	}
	log.FromContext(ctx).Info().
		Str("finding_id", d.FindingID).Str("outcome", string(d.Outcome)).
		Str("action_class", string(d.Plan.ActionClass)).Msg("decision made")
	return nil
}

// current re-reads the finding the job was queued for and says why it no
// longer qualifies for a decision ("" when it does). A failed read, or no
// reader wired, is an error so River retries: the queued snapshot is never
// decided on in its place. A finding that no longer exists is a known answer
// and cancels. The read is consistent: decide is enqueued right after the
// enrichment insert, and a replica that has not seen it returns the old score,
// which would cancel the decision for good. A resolved finding qualifies only
// when pendingThreat is set and it is a threat detection (DecideArgs).
func (w *RespondWorker) current(ctx context.Context, id string, pendingThreat bool) (finding.Finding, string, error) {
	if w.findings == nil || w.suppress == nil {
		return finding.Finding{}, "", fmt.Errorf("current %s: no finding or suppression reader wired", id)
	}
	f, err := w.findings.Get(dbutil.ReadOwnWrites(ctx), id)
	if errors.Is(err, finding.ErrNotFound) {
		return finding.Finding{ID: id}, "finding no longer exists", nil
	}
	if err != nil {
		return finding.Finding{}, "", fmt.Errorf("current %s: %w", id, err)
	}
	threatCard := pendingThreat && f.Type == "threat"
	switch {
	case f.AlertOnly():
		return f, "alert-only finding", nil
	case f.Resolved() && !threatCard:
		return f, "resolved", nil
	case f.Score < enrich.ThresholdPipeline:
		return f, fmt.Sprintf("score %d below the pipeline threshold %d", f.Score, enrich.ThresholdPipeline), nil
	}
	suppressed, err := w.suppress.IsSuppressed(ctx, id)
	if err != nil {
		return finding.Finding{}, "", fmt.Errorf("current %s: suppression: %w", id, err)
	}
	if suppressed {
		return f, "suppressed", nil
	}
	return f, "", nil
}
