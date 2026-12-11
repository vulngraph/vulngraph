package sandbox

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/scanner/iac"
)

// The child returns what an in-process scan would.
func TestScan_RunsTheScanInAChild(t *testing.T) {
	res, err := Scan(context.Background(), map[string]string{"main.tf": `resource "aws_s3_bucket" "b" { acl = "public-read" }`}, CurrentLimits(), iac.ScanOptions{})
	require.NoError(t, err)
	var rules []string
	for _, is := range res.Issues {
		rules = append(rules, is.RuleID)
	}
	require.Contains(t, rules, "iac-tf-s3-public-acl")
	require.False(t, res.Truncated)
}

// Input that crashes the parser — a stack overflow no recover catches — ends
// the child, not the caller, and the scan reports why.
func TestScan_ParserCrashEndsOnlyTheChild(t *testing.T) {
	n := 200000
	src := "resource \"aws_s3_bucket\" \"b\" {\n  a = " + strings.Repeat("(", n) + "1" + strings.Repeat(")", n) + "\n}\n"
	_, err := Scan(context.Background(), map[string]string{"main.tf": src}, CurrentLimits(), iac.ScanOptions{})
	var f *Failure
	require.ErrorAs(t, err, &f)
	require.Contains(t, f.Reason, "stopped")
}

// cpuHeavy is CPU-heavy, memory-light input: tens of thousands of bare
// instances, each judged by every instance check (seconds of CPU in about
// 60 MiB), so a test of the CPU or wall limit is not ended by memory first.
func cpuHeavy() map[string]string {
	var b strings.Builder
	for i := range 25000 {
		fmt.Fprintf(&b, "resource \"aws_instance\" \"r%d\" {}\n", i)
	}
	return map[string]string{"main.tf": b.String()}
}

// A child past its CPU limit is ended by it, and the scan says so.
func TestScan_CPULimitKillsTheChild(t *testing.T) {
	limits := CurrentLimits()
	limits.CPU, limits.Wall = time.Second, 5*time.Minute
	_, err := Scan(context.Background(), cpuHeavy(), limits, iac.ScanOptions{})
	var f *Failure
	require.ErrorAs(t, err, &f)
	require.Contains(t, f.Reason, "CPU time limit")
}

// A child past its wall-clock deadline is killed, and the scan says so.
func TestScan_WallLimitKillsTheChild(t *testing.T) {
	limits := CurrentLimits()
	limits.CPU, limits.Wall = time.Hour, 300*time.Millisecond
	_, err := Scan(context.Background(), cpuHeavy(), limits, iac.ScanOptions{})
	var f *Failure
	require.ErrorAs(t, err, &f)
	require.Contains(t, f.Reason, "time limit")
	require.NotContains(t, f.Reason, "CPU")
}

// A caller that gives up is told the scan was cancelled, not that it ran out
// of time.
func TestScan_CancelIsNotATimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	limits := CurrentLimits()
	limits.CPU = time.Hour
	_, err := Scan(ctx, cpuHeavy(), limits, iac.ScanOptions{})
	var f *Failure
	require.ErrorAs(t, err, &f)
	require.Equal(t, "cancelled", f.Reason)
}

// The child gets its limits and nothing else of the parent's environment.
func TestScan_ChildEnvironmentIsMinimal(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "should-not-leak")
	res, err := Scan(context.Background(), map[string]string{"main.tf": `resource "aws_s3_bucket" "b" { acl = "public-read" }`}, CurrentLimits(), iac.ScanOptions{})
	require.NoError(t, err)
	require.NotEmpty(t, res.Issues)
	require.Equal(t, []string{ChildEnv, "GOMEMLIMIT"}, envNames(childEnv(CurrentLimits())))
}

// A child whose output exceeds the cap is cut off, never decoded.
func TestScan_OutputIsCapped(t *testing.T) {
	limits := CurrentLimits()
	limits.MaxOutput = 16
	_, err := Scan(context.Background(), map[string]string{"main.tf": `resource "aws_s3_bucket" "b" { acl = "public-read" }`}, limits, iac.ScanOptions{})
	var f *Failure
	require.ErrorAs(t, err, &f)
	require.Contains(t, f.Reason, "output")
}

func envNames(env []string) []string {
	var out []string
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		out = append(out, name)
	}
	return out
}

// A child's Go heap aims at 70% of its budget, and its hard ceiling sits
// above the budget by a quarter of it, at least 256 MiB: the runtime's own
// mappings and a collection in flight count against RLIMIT_DATA too.
func TestChildMemoryLimits(t *testing.T) {
	const mib = int64(1) << 20
	require.Equal(t, 700*mib, softLimit(1000*mib))
	require.Equal(t, 768*mib, hardLimit(512*mib))
	require.Equal(t, 1280*mib, hardLimit(1024*mib))
	require.Equal(t, 512*mib, childMemory(768*mib), "the largest budget whose ceiling fits the slice")
}

// The plan runs two children where each fits at least the floor, one where
// only one does, and none below that; a configured total wins over the
// container limit, and the ceiling cuts either. Every child's hard ceiling,
// headroom included, fits within the plan's total.
func TestPlanMemory(t *testing.T) {
	const gib = int64(1) << 30
	for name, tc := range map[string]struct {
		cgroup, configured, ceiling int64
		children                    int
	}{
		"16 GiB container":      {16 * gib, 0, 16 * gib, 2},
		"8 GiB container":       {8 * gib, 0, 8 * gib, 2},
		"4 GiB container":       {4 * gib, 0, 4 * gib, 1},
		"2 GiB container":       {2 * gib, 0, 2 * gib, 0},
		"configured":            {4 * gib, 2 * gib, 4 * gib, 2},
		"configured, ceilinged": {4 * gib, 3 * gib, gib, 1},
		"no room":               {4 * gib, 0, 100 << 20, 0},
		"no limit visible":      {0, 0, 0, defaultChildren},
	} {
		p := PlanMemory(tc.cgroup, tc.configured, tc.ceiling)
		require.Equal(t, tc.children, p.Children, name)
		require.Equal(t, int64(p.Children)*hardLimit(p.ChildMemory), p.Total, name)
		if tc.cgroup == 0 {
			continue
		}
		budget := tc.cgroup * SharePercent / 100
		if tc.configured > 0 {
			budget = tc.configured
		}
		require.LessOrEqual(t, p.Total, min(budget, tc.ceiling), name)
		if p.Children > 0 {
			require.GreaterOrEqual(t, p.ChildMemory, minChildMemory, name)
			require.LessOrEqual(t, hardLimit(p.ChildMemory), maxChildMemory, name)
		}
	}
}
