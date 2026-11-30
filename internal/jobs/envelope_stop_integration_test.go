//go:build integration

package jobs

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func envelopeAbortReason(directory string, dense bool, readFailures int64) error {
	if _, err := os.Stat(filepath.Join(directory, "diagnostic-stop.json")); err == nil {
		return fmt.Errorf("diagnostic stop requested; retain unfinished work and final audit")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("diagnostic stop check: %w", err)
	}
	if dense && readFailures > 0 {
		return fmt.Errorf("dense diagnostic stopped after a workload read error")
	}
	return nil
}

func envelopeRequireRunning(t *testing.T, ctx context.Context, trace *envelopeTrace, report *envelopeReport) {
	t.Helper()
	if err := envelopeAbortReason(os.Getenv("PERF_ENVELOPE_DIR"), envelopeDense(ctx) != nil, trace.readFailures.Load()); err != nil {
		report.Failures = append(report.Failures, err.Error())
		t.Fatal(err)
	}
}

func TestEnvelopeAbortReason(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, envelopeAbortReason(dir, true, 0))
	require.NoError(t, envelopeAbortReason(dir, false, 1))
	require.ErrorContains(t, envelopeAbortReason(dir, true, 1), "read error")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "diagnostic-stop.json"), []byte(`{"reason":"stop"}`), 0600))
	require.ErrorContains(t, envelopeAbortReason(dir, false, 0), "diagnostic stop requested")
}
