// Command graph is the single Vulngraph binary.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/vulngraph/vulngraph/internal/memlimit"
	"github.com/vulngraph/vulngraph/internal/migrate"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const usage = "usage: graph <serve|worker|scanner|migrate|user|keys|bootstrap|healthcheck|node-posture|scan|demo|savedquery|version>"

// version is the release this binary was built from, stamped at build time with
// -ldflags "-X main.version=<tag>" (Dockerfile ARG VERSION). Unstamped builds
// report "dev".
var version = "dev"

// The graph engine buffer-pool defaults, mirrored by openGraphDB (worker) and the serve-graph-engine
// block. Declared here because the memory budget must account for the same numbers.
const (
	defaultWorkerEngineBufferMB = 1280
	defaultServeEngineBufferMB  = 512
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := loadEnvFile(os.LookupEnv, os.Setenv); err != nil {
		fmt.Fprintln(os.Stderr, "graph:", err)
		os.Exit(1)
	}
	if err := run(ctx, os.Args, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "graph:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string) error {
	if len(args) < 2 {
		return fmt.Errorf("%s", usage)
	}

	switch args[1] {
	case "serve":
		applyMemoryBudget(ctx, getenv, 0, memlimit.Apply) // the graph lives on the worker
		return serve(ctx, getenv)
	case "worker":
		applyMemoryBudget(ctx, getenv, workerEngineBufferMB(getenv), memlimit.ApplyWorker)
		return worker(ctx, getenv)
	case "scanner":
		applyMemoryBudget(ctx, getenv, 0, memlimit.Apply) // no graph engine on the scanner pod
		return scanner(ctx, getenv)
	case "migrate":
		return migrate.Run(ctx, pgDSN(getenv), chDSN(getenv))
	case "user":
		return userCmd(ctx, args[2:], getenv)
	case "keys":
		return keysCmd(ctx, args[2:], getenv)
	case "bootstrap":
		return bootstrap(ctx, getenv)
	case "healthcheck":
		return healthcheck(ctx, args[2:], getenv)
	case "node-posture":
		return nodePosture(ctx, args[2:], os.Stdout)
	case "scan":
		return scanCmd(ctx, args[2:], getenv, os.Stdout, os.Stderr)
	case "demo":
		return demoCmd(ctx, args[2:], getenv, os.Stdout)
	case "savedquery":
		return savedQueryCmd(ctx, args[2:], getenv, os.Stdout)
	case "version":
		return printVersion(os.Stdout)
	default:
		return fmt.Errorf("unknown command %q (%s)", args[1], usage)
	}
}

func printVersion(w io.Writer) error {
	if _, err := fmt.Fprintln(w, version); err != nil {
		return fmt.Errorf("version: %w", err)
	}
	return nil
}

// applyMemoryBudget sizes the Go heap ceiling against the container's real memory
// limit before any real allocation starts, and logs the arithmetic exactly once.
//
// It must run here rather than inside openGraphDB: the budget has to be installed
// even when the graph engine is disabled, and it has to be installed BEFORE the
// collectors and the graph engine rebuild start allocating, not after. engineBufferMB is how
// much of the container is spoken for by the cgo buffer pool, which GOMEMLIMIT
// cannot see — see internal/memlimit.
//
// apply is memlimit.ApplyWorker for the process that runs the admission
// controller and memlimit.Apply for the others.
func applyMemoryBudget(ctx context.Context, getenv func(string) string, engineBufferMB int, apply func(func(string) string, int) memlimit.Budget) {
	b := apply(getenv, engineBufferMB)
	log.FromContext(ctx).Info().
		Int64("cgroup_mib", b.CgroupLimit/memlimit.MiB).
		Int64("engine_buffer_mib", b.EngineBuffer/memlimit.MiB).
		Int64("reserve_mib", b.Reserve/memlimit.MiB).
		Int64("go_limit_mib", b.GoLimit/memlimit.MiB).
		Bool("applied", b.Applied).
		Int("gogc", b.GCPercent).
		Msg("memory budget: " + b.Reason)
}

// workerEngineBufferMB and serveEngineBufferMB resolve the graph engine buffer-pool size the
// same way the code that opens the graph engine does. Kept beside the budget so the two can
// never read different values — the drift that made the budget unauditable.
func workerEngineBufferMB(getenv func(string) string) int {
	if getenv("GRAPH_RPC_PORT") == "" {
		return 0 // graph engine disabled — no cgo pool to account for
	}
	return envInt(getenv, "GRAPH_MEMORY_MB", defaultWorkerEngineBufferMB)
}

func envInt(getenv func(string) string, key string, fallback int) int {
	if n, err := strconv.ParseInt(strings.TrimSpace(getenv(key)), 10, 32); err == nil && n > 0 {
		return int(n)
	}
	return fallback
}

func pgDSN(getenv func(string) string) string {
	return envOr(getenv, "DATABASE_URL", "postgres://graph:graph@localhost:5432/graph?sslmode=disable")
}

func chDSN(getenv func(string) string) string {
	return envOr(getenv, "CLICKHOUSE_URL", "clickhouse://graph:graph@localhost:9000/graph")
}

func envOr(getenv func(string) string, key, fallback string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return fallback
}
