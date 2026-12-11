package sandbox

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The child returns what an in-process scan would.
func TestScan_RunsTheScanInAChild(t *testing.T) {
	res, err := Scan(context.Background(), map[string]string{"main.tf": `resource "aws_s3_bucket" "b" { acl = "public-read" }`}, CurrentLimits())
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
	_, err := Scan(context.Background(), map[string]string{"main.tf": src}, CurrentLimits())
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
	_, err := Scan(context.Background(), cpuHeavy(), limits)
	var f *Failure
	require.ErrorAs(t, err, &f)
	require.Contains(t, f.Reason, "CPU time limit")
}

// A child past its wall-clock deadline is killed, and the scan says so.
func TestScan_WallLimitKillsTheChild(t *testing.T) {
	limits := CurrentLimits()
	limits.CPU, limits.Wall = time.Hour, 300*time.Millisecond
	_, err := Scan(context.Background(), cpuHeavy(), limits)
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
	_, err := Scan(ctx, cpuHeavy(), limits)
	var f *Failure
	require.ErrorAs(t, err, &f)
	require.Equal(t, "cancelled", f.Reason)
}

// The child gets its limits and nothing else of the parent's environment.
func TestScan_ChildEnvironmentIsMinimal(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "should-not-leak")
	res, err := Scan(context.Background(), map[string]string{"main.tf": `resource "aws_s3_bucket" "b" { acl = "public-read" }`}, CurrentLimits())
	require.NoError(t, err)
	require.NotEmpty(t, res.Issues)
	require.Equal(t, []string{ChildEnv, "GOMEMLIMIT"}, envNames(childEnv(CurrentLimits())))
}

// A child whose output exceeds the cap is cut off, never decoded.
func TestScan_OutputIsCapped(t *testing.T) {
	limits := CurrentLimits()
	limits.MaxOutput = 16
	_, err := Scan(context.Background(), map[string]string{"main.tf": `resource "aws_s3_bucket" "b" { acl = "public-read" }`}, limits)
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

// The plan runs two children where each fits at least the floor, one where
// only one does, and none below that; a configured total wins over the
// container limit.
func TestPlanMemory(t *testing.T) {
	const gib = int64(1) << 30
	for name, tc := range map[string]struct {
		cgroup, configured int64
		children           int
		child              int64
	}{
		"16 GiB container": {16 * gib, 0, 2, maxChildMemory},
		"8 GiB container":  {8 * gib, 0, 2, 8 * gib * SharePercent / 100 / 2},
		"4 GiB container":  {4 * gib, 0, 1, 4 * gib * SharePercent / 100},
		"2 GiB container":  {2 * gib, 0, 0, 0},
		"configured":       {4 * gib, 2 * gib, 2, gib},
		"no limit visible": {0, 0, defaultChildren, devMemory},
	} {
		p := PlanMemory(tc.cgroup, tc.configured)
		require.Equal(t, tc.children, p.Children, name)
		require.Equal(t, tc.child, p.ChildMemory, name)
		require.Equal(t, int64(p.Children)*p.ChildMemory, p.Total, name)
	}
}
