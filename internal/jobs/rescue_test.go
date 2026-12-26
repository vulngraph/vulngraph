package jobs

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kindLiteralsInPackage parses this package's source and collects the string
// literal returned by every `func (XxxArgs) Kind() string` method.
func kindLiteralsInPackage(t *testing.T) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	kinds := map[string]bool{}
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "Kind" || fn.Recv == nil || len(fn.Body.List) != 1 {
				continue
			}
			ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				continue
			}
			lit, ok := ret.Results[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			kind, err := strconv.Unquote(lit.Value)
			require.NoError(t, err)
			kinds[kind] = true
		}
		return nil
	})
	require.NoError(t, err)
	require.NotEmpty(t, kinds, "no Kind() methods found — parser broken?")
	return kinds
}

// TestAllJobKindsRescuable locks rescueRegistrations to the full set of job
// kinds declared in this package. A kind missing from the rescue set is
// permanently DISCARDED by any leader pod that doesn't work it (River
// JobRescuer behaviour) — add the new args type to rescueRegistrations.
func TestAllJobKindsRescuable(t *testing.T) {
	declared := kindLiteralsInPackage(t)
	rescuable := rescueRegistrations()

	for kind := range declared {
		assert.Contains(t, rescuable, kind,
			"job kind %q has no rescue-only registration; add rescueEntry for it in rescue.go", kind)
	}
	for kind := range rescuable {
		assert.Contains(t, declared, kind,
			"rescueRegistrations has %q but no Kind() method declares it", kind)
	}
}

// TestAddRescueOnlyWorkersSkipsRealRegistrations proves the fill-in never
// clobbers or panics over a real worker: a kind registered for real stays
// registered, and every other kind becomes known to the client.
func TestAddRescueOnlyWorkersSkipsRealRegistrations(t *testing.T) {
	workers := river.NewWorkers()
	river.AddWorker(workers, &CorrelateWorker{}) // real registration, kind "correlate"

	require.NotPanics(t, func() { addRescueOnlyWorkers(workers) })

	// Every kind must now be taken: a fresh rescue registration errors as duplicate.
	for kind, reg := range rescueRegistrations() {
		err := reg.register(workers)
		require.Error(t, err, "kind %q was not registered by addRescueOnlyWorkers", kind)
		assert.True(t, strings.Contains(err.Error(), "already registered"),
			"unexpected error for kind %q: %v", kind, err)
	}
}

// TestRescueOnlyWorkerReportsRealTimeout pins the fix for the rescuer
// re-running long scans: River's JobRescuer leaves a running job alone while
// it is younger than its kind's Timeout, so a rescue-only registration must
// report the REAL worker's Timeout. With WorkerDefaults (Timeout 0) a
// worker-pod leader declared a 4h nuclei scan stuck at the 1h default
// RescueStuckJobsAfter and retried or discarded it mid-run.
func TestRescueOnlyWorkerReportsRealTimeout(t *testing.T) {
	regs := rescueRegistrations()
	want := map[string]time.Duration{
		CorrelateArgs{}.Kind():     (&CorrelateWorker{}).Timeout(nil),
		RefreshOSVArgs{}.Kind():    OSVWorker{}.Timeout(nil),
		SyncConnectorArgs{}.Kind(): SyncWorker{}.Timeout(nil),
	}
	for kind, timeout := range want {
		require.Equal(t, timeout, regs[kind].timeout, "rescue-only %q must report its real worker's Timeout", kind)
	}

}

// A pod that fetches a kind it cannot work hands the job back without
// spending an attempt, so it is never discarded for want of a worker here. It
// logs the first hand-back and every rescueOnlyLogEvery-th, counted on its own
// hand-backs only.
func TestRescueOnlyWorkerHandsTheJobBack(t *testing.T) {
	w := rescueOnlyWorker[RefreshOSVArgs]{Worker: &OSVWorker{}}
	for done, logged := range map[int]bool{0: true, 1: false, rescueOnlyLogEvery - 1: true, rescueOnlyLogEvery: false} {
		job := &river.Job[RefreshOSVArgs]{JobRow: &rivertype.JobRow{ID: 7, Attempt: 3, MaxAttempts: 3,
			Metadata: []byte(fmt.Sprintf(`{"snoozes":%d,"output":{"rescue_hand_backs":%d}}`, done*3, done))}}
		out := captureLog(t, func() {
			err := w.Work(t.Context(), job)
			var snooze *river.JobSnoozeError
			require.ErrorAs(t, err, &snooze)
			assert.Equal(t, rescueOnlyHandBack, snooze.Duration)
			require.ErrorIs(t, err, errRescueOnly)
		})
		lines := logLinesWith(out, "handed back for a pod that can run it")
		if logged {
			require.Len(t, lines, 1, done)
			assert.Contains(t, lines[0], `"kind":"refresh_osv"`, done)
			assert.Contains(t, lines[0], fmt.Sprintf(`"hand_backs":%d`, done+1), done)
		} else {
			assert.Empty(t, lines, done)
		}
	}
}

// The cap counts the stub's own hand-backs, never River's shared snoozes: a
// healthy job that capacity admission, lane leases or its own worker snoozed
// hundreds of times is handed back, not failed. Past 60 of the stub's own,
// no pod has taken the job: it fails as a real error, which spends an attempt
// and reaches River's retry and discard, the error handler and the job error
// alarms, instead of being handed back forever.
func TestRescueOnlyWorkerFailsTheJobPastTheCap(t *testing.T) {
	w := rescueOnlyWorker[RefreshOSVArgs]{Worker: &OSVWorker{}}
	handedBack := []string{"", "{}", "not json", `{"snoozes":500}`, `{"snoozes":500,"output":"partial_inventory"}`,
		fmt.Sprintf(`{"snoozes":500,"output":{"rescue_hand_backs":%d}}`, rescueOnlyMaxHandBacks-1)}
	for _, metadata := range handedBack {
		err := w.Work(t.Context(), &river.Job[RefreshOSVArgs]{JobRow: &rivertype.JobRow{ID: 7, Metadata: []byte(metadata)}})
		var snooze *river.JobSnoozeError
		require.ErrorAs(t, err, &snooze, metadata)
	}
	for _, n := range []int{rescueOnlyMaxHandBacks, rescueOnlyMaxHandBacks + 5} {
		metadata := fmt.Sprintf(`{"snoozes":%d,"output":{"rescue_hand_backs":%d}}`, n, n)
		err := w.Work(t.Context(), &river.Job[RefreshOSVArgs]{JobRow: &rivertype.JobRow{ID: 7, Metadata: []byte(metadata)}})
		require.ErrorIs(t, err, errRescueOnly)
		var snooze *river.JobSnoozeError
		require.False(t, errors.As(err, &snooze), "a capped job is failed, not snoozed again")
	}
}
