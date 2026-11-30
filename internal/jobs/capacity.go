package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// River considers running attempts for rescue after one hour and exempts a
// kind while its own timeout has not elapsed since fetch. The worker timeout
// itself starts after middleware, so admission and execution need a shared
// outer deadline. Leave a minute for cooperative shutdown and acknowledgment.
const capacityRescueAfter = time.Hour

var capacityJobKinds = rescueRegistrations()

// Admission precedes Work, including Collect and whole-Result allocation. The
// graph owns admission at its service entrypoints so boot/recovery cannot bypass
// it, and a River wrapper cannot acquire a second permit around the same build.
type capacityMiddleware struct {
	river.MiddlewareDefaults
	controller  *worklimit.Controller
	rescueAfter time.Duration
}

// WorkerMiddleware is shared by the production client and integrated replays.
// Admission is outermost so waiting jobs do not enter collectors or stamp success.
func WorkerMiddleware(controller *worklimit.Controller, metrics *obs.Metrics, pending ...*enrichwork.Repo) []rivertype.Middleware {
	var middleware []rivertype.Middleware
	if controller != nil {
		middleware = append(middleware, &capacityMiddleware{controller: controller, rescueAfter: capacityRescueAfter})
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
		if job.AttemptedAt != nil {
			horizon := max(m.rescueAfter, capacityJobKinds[job.Kind].timeout)
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, job.AttemptedAt.Add(horizon-min(time.Minute, horizon/10)))
			defer cancel()
		}
		err = m.controller.Run(ctx, class, inner)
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

func capacityClass(kind string) (worklimit.Class, bool) {
	switch kind {
	case "ladybug_rebuild", "enqueue_syncs":
		return "", false
	case "sync_connector", "discover_aws_orgs":
		return worklimit.Sync, true
	case "correlate":
		return worklimit.Correlate, true
	case "refresh_osv", "refresh_vm_vuln", "refresh_image_vuln", "refresh_base_images", "refresh_osv_malfeed", "refresh_distro_advisories":
		return worklimit.Bulk, true
	default:
		return worklimit.Enrich, true
	}
}
