package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// River's global rescue age is measured from the database fetch. Long-running
// kinds report their own larger rescue window and enforce execution time in Work;
// the short kinds (shortRescueKinds) are rescued sooner by RunShortRescuer.
const capacityRescueAfter = time.Hour
const longJobAdmissionSlack = 5 * time.Minute

var capacityJobKinds = rescueRegistrations()

// Admission precedes Work, including Collect and whole-Result allocation. The
// graph owns admission at its service entrypoints so boot/recovery cannot bypass
// it, and a River wrapper cannot acquire a second permit around the same build.
type capacityMiddleware struct {
	river.MiddlewareDefaults
	controller  *worklimit.Controller
	rescueAfter time.Duration
	kinds       map[string]rescueRegistration
}

func newCapacityMiddleware(controller *worklimit.Controller) *capacityMiddleware {
	return &capacityMiddleware{controller: controller, rescueAfter: capacityRescueAfter, kinds: capacityJobKinds}
}

// WorkerMiddleware is shared by the production client and integrated replays.
// Admission is outermost so waiting jobs do not enter collectors or stamp success.
func WorkerMiddleware(controller *worklimit.Controller, metrics *obs.Metrics, pending ...*enrichwork.Repo) []rivertype.Middleware {
	var middleware []rivertype.Middleware
	if controller != nil {
		middleware = append(middleware, newCapacityMiddleware(controller))
	}
	if metrics != nil {
		middleware = append(middleware, &obsMiddleware{m: metrics})
	}
	if len(pending) > 0 && pending[0] != nil {
		middleware = append(middleware, &enrichwork.Middleware{Repo: pending[0]})
	}
	return middleware
}

func (m *capacityMiddleware) Work(ctx context.Context, job *rivertype.JobRow, inner func(context.Context) error) error {
	class, managed := capacityClass(job.Kind)
	var err error
	if managed {
		var latestStart time.Time
		if job.AttemptedAt != nil {
			registration := m.kinds[job.Kind]
			execution := registration.executionTimeout
			if execution == 0 {
				execution = river.JobTimeoutDefault
			}
			horizon := m.rescueHorizon(registration)
			rescueDeadline := job.AttemptedAt.Add(horizon - min(time.Minute, horizon/10))
			latestStart = rescueDeadline.Add(-execution)
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(withHardStop(ctx, rescueDeadline), rescueDeadline)
			defer cancel()
		}
		// The lease context, before River's job timeout: a sync's write window
		// follows its cancellations (withCancelSource).
		err = m.controller.RunKeyedBefore(ctx, class, latestStart, heldKey(job), func(work context.Context) error {
			return inner(withCancelSource(work))
		})
	} else {
		err = inner(ctx)
	}
	if errors.Is(err, worklimit.ErrDeferred) {
		// No success acknowledgement and no failure retry consumption. A restart
		// still finds the same pending work in Postgres.
		return river.JobSnooze(worklimit.RetryAfter)
	}
	return err
}

// rescueHorizon is how long after its fetch an attempt of this kind may be
// rescued: a short kind's own age, else River's. Admission and the hard stop
// end inside it, so a live attempt is never rescued.
func (m *capacityMiddleware) rescueHorizon(reg rescueRegistration) time.Duration {
	if reg.rescueAge > 0 {
		return reg.rescueAge
	}
	return max(m.rescueAfter, reg.timeout)
}

// heldKey names the work whose memory use repeats between executions: one
// connector's sync holds about what it held last time. Everything else is
// unkeyed and limited by count alone. Arguments that do not parse are unkeyed
// too; the worker itself reports them.
func heldKey(job *rivertype.JobRow) string {
	if job.Kind != (SyncConnectorArgs{}).Kind() {
		return ""
	}
	var args SyncConnectorArgs
	if err := json.Unmarshal(job.EncodedArgs, &args); err != nil {
		return ""
	}
	return args.ConnectorID
}

func capacityClass(kind string) (worklimit.Class, bool) {
	switch kind {
	case "graph_rebuild", "enqueue_syncs":
		return "", false
	case "sync_connector", "discover_aws_orgs":
		return worklimit.Sync, true
	case "correlate":
		return worklimit.Correlate, true
	case "decide":
		return worklimit.Decide, true
	case "refresh_osv", "refresh_vm_vuln", "refresh_image_vuln", "refresh_base_images", "refresh_osv_malfeed", "refresh_distro_advisories":
		return worklimit.Bulk, true
	default:
		return worklimit.Enrich, true
	}
}
