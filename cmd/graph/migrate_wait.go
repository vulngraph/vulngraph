package main

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/migrate"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Timing for waitForMigrations. The backoff is fast enough to start promptly
// once the serve pod's migrate init container finishes, slow enough not to
// hammer a database that is mid-migration. A wait longer than warnAfter is
// not a rollout in progress: the operator most likely never ran the migrate
// job, so it is logged at warn.
type migrationWaitTiming struct {
	minBackoff, maxBackoff, warnAfter time.Duration
}

var defaultMigrationWaitTiming = migrationWaitTiming{
	minBackoff: time.Second,
	maxBackoff: 30 * time.Second,
	warnAfter:  5 * time.Minute,
}

type migrationStatusFunc func(ctx context.Context) ([]migrate.DBStatus, error)

// waitForMigrations blocks until every migration set reports Applied >= Target.
//
// Only the serve pod runs `graph migrate` (its init container), so on an
// upgrade the worker and scanner start alongside it, not after it. Starting
// early means querying columns that do not exist yet (a MaxAttempts-1 job
// then fails permanently), and writing into a ClickHouse table that a
// migration is rebuilding by INSERT ... SELECT + EXCHANGE loses those writes.
// Blocking here, before any River client or ingest starts, keeps the pod
// unready (its readiness endpoint is not served yet) until the schema matches
// the binary. A database AHEAD of the binary (a rollback, or old pods during a
// rollout) is fine: migrations are additive.
//
// A Status error is retried, not fatal: the databases may still be starting.
//
// wait mirrors the loop for the worker's status endpoint and gauge: set while
// migrations are pending, cleared when they are applied.
// migrationWaitRecorder is what the wait loop reports to: the worker's status
// endpoint (graphstore.MigrationWait) or nothing, for the scanner.
type migrationWaitRecorder interface {
	Set(pending []string)
	Clear()
}

// noMigrationWait records nothing. The scanner serves no graph status, and must
// not reach graphstore code (internal/migrate checks what the scanner reaches).
type noMigrationWait struct{}

func (noMigrationWait) Set([]string) {}
func (noMigrationWait) Clear()       {}

func waitForMigrations(ctx context.Context, status migrationStatusFunc, timing migrationWaitTiming, wait migrationWaitRecorder) error {
	logger := log.FromContext(ctx)
	backoff := timing.minBackoff
	waited := false
	started := time.Now()
	for {
		statuses, err := status(ctx)
		if err == nil {
			pending := pendingMigrations(statuses)
			if len(pending) == 0 {
				wait.Clear()
				if waited {
					logger.Info().Msg("migrations applied — starting")
				}
				return nil
			}
			wait.Set(pending)
			event := logger.Info()
			if time.Since(started) >= timing.warnAfter {
				event = logger.Warn()
			}
			event.Strs("pending", pending).Dur("waited", time.Since(started).Round(time.Second)).Dur("retry_in", backoff).
				Msg("waiting for migrations: run the migrate job (the serve pod's migrate init container applies them); no syncs, correlation or graph build run until then")
		} else {
			logger.Warn().Err(err).Dur("retry_in", backoff).Msg("migration status unavailable — retrying")
		}
		waited = true

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("waitForMigrations: %w", ctx.Err())
		case <-timer.C:
		}
		backoff = min(backoff*2, timing.maxBackoff)
	}
}

// pendingMigrations describes each migration set still behind the binary.
func pendingMigrations(statuses []migrate.DBStatus) []string {
	var out []string
	for _, s := range statuses {
		if s.Pending {
			out = append(out, fmt.Sprintf("%s %d<%d", s.DB, s.Applied, s.Target))
		}
	}
	return out
}

// startMigrationWaitStatus serves the graph RPC's status routes while the
// worker waits for migrations, so serve can say why the graph is missing. It
// binds the port the real RPC server uses, so the returned stop must run
// before that server starts; it blocks until the port is free. A worker with
// no graph engine (GRAPH_RPC_PORT unset) has no RPC and starts nothing.
func startMigrationWaitStatus(ctx context.Context, getenv func(string) string, wait *graphstore.MigrationWait) (stop func()) {
	port := getenv("GRAPH_RPC_PORT")
	if port == "" {
		return func() {}
	}
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	safego(serveCtx, "migration-wait-status", func() {
		defer close(done)
		h := graphstore.NewMigrationWaitHandler(wait)
		if err := graphstore.StartInternalServer(serveCtx, h, net.JoinHostPort("", port), getenv("GRAPH_RPC_SECRET")); err != nil {
			log.FromContext(ctx).Error().Err(err).Msg("worker: migration wait status server exited")
		}
	})
	return func() {
		cancel()
		<-done
	}
}

// migrateStatus reads migration status for the databases getenv points at.
func migrateStatus(getenv func(string) string) migrationStatusFunc {
	return func(ctx context.Context) ([]migrate.DBStatus, error) {
		statuses, err := migrate.Status(ctx, pgDSN(getenv), chDSN(getenv))
		if err != nil {
			return nil, fmt.Errorf("migrateStatus: %w", err)
		}
		return statuses, nil
	}
}
