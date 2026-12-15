// Command graph is the single Vulngraph binary.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/vulngraph/vulngraph/internal/memlimit"
	"github.com/vulngraph/vulngraph/internal/migrate"
	"github.com/vulngraph/vulngraph/internal/scanner/iac/sandbox"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const commandList = "<serve|worker|scanner|migrate|user|keys|bootstrap|healthcheck|node-posture|scan|demo|savedquery|version>"

// usageText names the binary as it was invoked: the release binary is
// `vulngraph`, the container image keeps `/graph`.
func usageText(arg0 string) string {
	return "usage: " + filepath.Base(arg0) + " " + commandList
}

// version is the release this binary was built from, stamped at build time with
// -ldflags "-X main.version=<tag>" (Dockerfile ARG VERSION). Unstamped builds
// report "dev".
var version = "dev"

// defaultGraphMemoryMB is the worker graph engine's memory when GRAPH_MEMORY_MB
// is unset (see openGraphDB).
const defaultGraphMemoryMB = 1280

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := loadEnvFile(os.LookupEnv, os.Setenv); err != nil {
		fmt.Fprintln(os.Stderr, filepath.Base(os.Args[0])+":", err)
		os.Exit(1)
	}
	if err := run(ctx, os.Args, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, filepath.Base(os.Args[0])+":", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string) error {
	if len(args) < 2 {
		return fmt.Errorf("%s", usageText(argv0(args)))
	}

	switch args[1] {
	case "serve":
		logMemoryBudget(ctx, memlimit.Apply(getenv))
		return serve(ctx, getenv)
	case "worker":
		plan, _ := applyWorkerMemory(ctx, getenv, memlimit.CgroupLimit(), memlimit.ApplyWorkerWithSandbox)
		sandbox.Configure(plan)
		return worker(ctx, getenv)
	case "scanner":
		logMemoryBudget(ctx, memlimit.Apply(getenv))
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
		return fmt.Errorf("unknown command %q (%s)", args[1], usageText(args[0]))
	}
}

func argv0(args []string) string {
	if len(args) == 0 {
		return "graph"
	}
	return args[0]
}

func printVersion(w io.Writer) error {
	if _, err := fmt.Fprintln(w, version); err != nil {
		return fmt.Errorf("version: %w", err)
	}
	return nil
}

// applyWorkerMemory sizes the worker's sandbox for the Terraform scans, which
// run as child processes in the worker's own container, then applies the
// worker's Go budget with the sandbox held back as its own reserve. The
// sandbox never gets more than leaves the worker its Go budget floor beside
// the reserve (memlimit.WorkerSandboxCeiling), so it can cost the worker
// children, never its GOMEMLIMIT.
func applyWorkerMemory(ctx context.Context, getenv func(string) string, cgroupLimit int64,
	apply func(getenv func(string) string, sandboxReserve int64) memlimit.Budget) (sandbox.Plan, memlimit.Budget) {
	ceiling := memlimit.WorkerSandboxCeilingAt(getenv, cgroupLimit)
	configured := int64(envInt(getenv, "IAC_SANDBOX_MEMORY_MIB", 0)) * memlimit.MiB
	plan := sandbox.PlanMemory(cgroupLimit, configured, ceiling)
	log.FromContext(ctx).Info().Int("children", plan.Children).Int64("child_mib", plan.ChildMemory/memlimit.MiB).
		Msg("iac sandbox memory: " + plan.Reason)
	b := apply(getenv, plan.Total)
	logMemoryBudget(ctx, b)
	return plan, b
}

// logMemoryBudget logs the Go heap budget memlimit installed, exactly once.
//
// The budget is installed in run rather than inside openGraphDB: it has to be
// installed even when the graph engine is disabled, and BEFORE the collectors
// and the graph engine rebuild start allocating. The graph is Go heap, so it is
// inside the budget; the worker's IaC sandbox children are not, so their plan
// is set aside first — see internal/memlimit.
func logMemoryBudget(ctx context.Context, b memlimit.Budget) {
	log.FromContext(ctx).Info().
		Int64("cgroup_mib", b.CgroupLimit/memlimit.MiB).
		Int64("reserve_mib", b.Reserve/memlimit.MiB).
		Int64("sandbox_reserve_mib", b.SandboxReserve/memlimit.MiB).
		Int64("go_limit_mib", b.GoLimit/memlimit.MiB).
		Bool("applied", b.Applied).
		Int("gogc", b.GCPercent).
		Msg("memory budget: " + b.Reason)
}

// workerGraphMemoryMB resolves GRAPH_MEMORY_MB, the memory a replacement graph
// is checked against until a built graph has been measured.
func workerGraphMemoryMB(getenv func(string) string) int {
	return envInt(getenv, "GRAPH_MEMORY_MB", defaultGraphMemoryMB)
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
