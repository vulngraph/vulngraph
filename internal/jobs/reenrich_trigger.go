package jobs

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
)

// reenrichTriggerInterval is how often the control lane re-checks that the
// corpus has had a full pass for the deployed LogicVersion. A pass that ends
// without converging (its round, skip or restart budget ran out) otherwise
// waits for the next worker boot, which on a stable deploy can be days.
const reenrichTriggerInterval = 6 * time.Hour

// ReenrichTriggerArgs starts a full pass when the deployed LogicVersion has
// none recorded as complete and no pass is queued or running: the periodic
// twin of the boot trigger (TriggerFullPassIfVersionChanged).
type ReenrichTriggerArgs struct{}

func (ReenrichTriggerArgs) Kind() string { return "reenrich_trigger" }

// InsertOpts puts the check on the reenrich lane, with the rounds it may start.
func (ReenrichTriggerArgs) InsertOpts() river.InsertOpts {
	opts := periodicSingletonOpts(queueReenrich, 1)
	opts.UniqueOpts.ByArgs = true
	return opts
}

// ReenrichTriggerWorker runs the boot trigger's check. The insert is the boot
// trigger's own (insertReenrichIfIdle), so the two cannot start two passes.
type ReenrichTriggerWorker struct {
	river.WorkerDefaults[ReenrichTriggerArgs]
	pool    *pgxpool.Pool
	checker FullPassChecker
}

func (w *ReenrichTriggerWorker) Work(ctx context.Context, _ *river.Job[ReenrichTriggerArgs]) error {
	if w.pool == nil {
		return nil // no pass wired in this process
	}
	TriggerFullPassIfVersionChanged(ctx, w.pool, w.checker)
	return nil
}
