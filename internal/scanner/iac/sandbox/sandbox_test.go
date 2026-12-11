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
	res, err := Scan(context.Background(), map[string]string{"main.tf": `resource "aws_s3_bucket" "b" { acl = "public-read" }`}, DefaultLimits)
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
	_, err := Scan(context.Background(), map[string]string{"main.tf": src}, DefaultLimits)
	var f *Failure
	require.ErrorAs(t, err, &f)
	require.Contains(t, f.Reason, "stopped")
}

// A child past its CPU or wall-clock limit is killed, and the scan reports it.
func TestScan_LimitsKillTheChild(t *testing.T) {
	files := map[string]string{} // about 24 MiB of index chains: seconds of parser CPU
	for i := range 24 {
		files[fmt.Sprintf("f%d.tf", i)] = "locals {\n x = a" + strings.Repeat("[0]", 340000) + "\n}\n"
	}
	for name, limits := range map[string]Limits{
		"cpu":  {CPU: time.Second, Memory: DefaultLimits.Memory, Stack: DefaultLimits.Stack, Wall: time.Minute, MaxOutput: DefaultLimits.MaxOutput},
		"wall": {CPU: time.Hour, Memory: DefaultLimits.Memory, Stack: DefaultLimits.Stack, Wall: 50 * time.Millisecond, MaxOutput: DefaultLimits.MaxOutput},
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			_, err := Scan(context.Background(), files, limits)
			var f *Failure
			require.ErrorAs(t, err, &f, "took %v", time.Since(start))
			require.NotContains(t, f.Reason, "output")
			t.Log(f.Reason, time.Since(start))
		})
	}
}

// A child whose output exceeds the cap is cut off, never decoded.
func TestScan_OutputIsCapped(t *testing.T) {
	limits := DefaultLimits
	limits.MaxOutput = 16
	_, err := Scan(context.Background(), map[string]string{"main.tf": `resource "aws_s3_bucket" "b" { acl = "public-read" }`}, limits)
	var f *Failure
	require.ErrorAs(t, err, &f)
	require.Contains(t, f.Reason, "output")
}
