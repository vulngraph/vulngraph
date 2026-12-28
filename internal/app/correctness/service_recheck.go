package correctness

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// probeTimeout bounds one probe's read.
	probeTimeout = 30 * time.Second
	// recheckConcurrency is how many probes a scheduled run, or this
	// process's re-check-now requests together, run at once.
	recheckConcurrency = 4
	// recheckBudget is how long a scheduled run starts new probes. The cases
	// it leaves are skipped, not recorded, inside the job's timeout.
	recheckBudget = 20 * time.Minute
)

// RecheckResult reports the outcomes and the number of matching cases.
type RecheckResult struct {
	Outcomes   []Outcome
	TotalCases int
	Truncated  bool
}

// RecheckNow runs the probes of the cases named, or of the first limit cases,
// and returns each result. It is read-only: nothing is recorded, and no state
// moves; only the scheduled re-check records. Any signed-in role. Each case
// costs one token of the caller's re-check budget, at most MaxRecheckNow
// cases a call, and every request of this process shares recheckConcurrency
// probe slots.
func (s *Service) RecheckNow(ctx context.Context, ids []string, limit int) (RecheckResult, error) {
	c, err := callerWith(ctx, auth.RoleViewer)
	if err != nil {
		return RecheckResult{}, fmt.Errorf("RecheckNow: %w", err)
	}
	if len(ids) > MaxRecheckNow {
		return RecheckResult{}, fmt.Errorf("RecheckNow: %w: at most %d case ids", ErrInvalid, MaxRecheckNow)
	}
	for _, id := range ids {
		if !validID(id) {
			return RecheckResult{}, fmt.Errorf("RecheckNow: %w: %q is not a truth case id", ErrInvalid, id)
		}
	}
	if limit < 0 || limit > MaxRecheckNow {
		return RecheckResult{}, fmt.Errorf("RecheckNow: %w: limit must be from 1 to %d (0 or absent is %d)", ErrInvalid, MaxRecheckNow, MaxRecheckNow)
	}
	if limit == 0 {
		limit = MaxRecheckNow
	}
	cases, err := s.repo.ListCases(ctx, CaseFilter{IDs: ids, Limit: MaxTruthCases})
	if err != nil {
		return RecheckResult{}, fmt.Errorf("RecheckNow: %w", err)
	}
	total := len(cases)
	if total > limit {
		cases = cases[:limit]
	}
	if err := allow(s.rechecks, c.user.ID, "re-checking", max(1, len(cases))); err != nil {
		return RecheckResult{}, fmt.Errorf("RecheckNow: %w", err)
	}
	out := make([]Outcome, len(cases))
	src := memoSources(s.src)
	skipped := s.runAll(ctx, src, cases, s.nowSlots, time.Time{}, func(i int, o Outcome) { out[i] = o })
	if skipped > 0 {
		return RecheckResult{}, fmt.Errorf("RecheckNow: %w", ctx.Err())
	}
	return RecheckResult{Outcomes: out, TotalCases: total, Truncated: total > limit}, nil
}

// RecheckAll runs every truth case's probe and records each result as it
// completes, so a run cut short keeps what it read. A probe is started only
// within the run's time budget; the cases left are counted as skipped and keep
// their last result. Each subject is read once per run. It is the scheduled
// re-check's: no caller is checked, and no transport serves it.
func (s *Service) RecheckAll(ctx context.Context) (Summary, error) {
	cases, err := s.repo.ListCases(ctx, CaseFilter{Limit: MaxTruthCases})
	if err != nil {
		return Summary{}, fmt.Errorf("RecheckAll: %w", err)
	}
	var (
		mu     sync.Mutex
		sum    Summary
		failed error
	)
	deadline := s.now().Add(s.budget)
	slots := make(chan struct{}, recheckConcurrency)
	sum.Skipped = s.runAll(ctx, memoSources(s.src), cases, slots, deadline, func(_ int, o Outcome) {
		regressed, err := s.record(ctx, o)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("record %s: %w", o.CaseID, err))
			return
		}
		sum.Total++
		switch o.Result {
		case ResultPass:
			sum.Pass++
		case ResultFail:
			sum.Fail++
		default:
			sum.Unknown++
		}
		if regressed {
			sum.RegressedCount++
			if len(sum.Regressed) < MaxSummaryRegressed {
				sum.Regressed = append(sum.Regressed, o.CaseID)
			}
		}
	})
	if failed != nil {
		return sum, fmt.Errorf("RecheckAll: %w", failed)
	}
	return sum, nil
}

// record stores one run. A panic while storing is an error of the run, so a
// run that lost a result is never complete.
func (s *Service) record(ctx context.Context, o Outcome) (regressed bool, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("recording panicked: %v", p)
		}
	}()
	_, regressed, err = s.repo.RecordRun(ctx, o.CaseID, o, s.now())
	return regressed, err
}

// CheckedVersion is the binary version the last after-deploy re-check
// recorded, "" when none has.
func (s *Service) CheckedVersion(ctx context.Context) (string, error) {
	v, err := s.repo.CheckedVersion(ctx)
	if err != nil {
		return "", fmt.Errorf("CheckedVersion: %w", err)
	}
	return v, nil
}

// MarkVersionChecked records that a complete re-check ran under version,
// after a correlation sweep of that version.
func (s *Service) MarkVersionChecked(ctx context.Context, version string) error {
	if err := s.repo.MarkVersionChecked(ctx, version, s.now()); err != nil {
		return fmt.Errorf("MarkVersionChecked: %w", err)
	}
	return nil
}

// runAll runs the cases' probes, one per slot, and hands each outcome to done
// as it completes. Once deadline (when set) has passed, or ctx is done, no new
// probe starts; it returns how many cases it skipped. A probe that panics is
// logged and reads unknown.
func (s *Service) runAll(ctx context.Context, src Sources, cases []TruthCase, slots chan struct{}, deadline time.Time,
	done func(i int, o Outcome)) int {
	var wg sync.WaitGroup
	skipped := 0
	for i, c := range cases {
		if !deadline.IsZero() && !s.now().Before(deadline) {
			skipped = len(cases) - i
			break
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			skipped = len(cases) - i
		}
		if skipped > 0 {
			break
		}
		wg.Add(1)
		o := outcome(c, ResultUnknown, "", "the probe failed")
		go func() {
			defer func() {
				if p := recover(); p != nil {
					log.FromContext(ctx).Error().Any("panic", p).Str("truth_case", c.ID).Msg("correctness: probe panicked")
				}
				finish(ctx, c.ID, func() { done(i, o) })
				<-slots
				wg.Done()
			}()
			o = evaluate(ctx, src, c)
		}()
	}
	wg.Wait()
	return skipped
}

// finish hands an outcome on (recording it, in a scheduled run). A panic
// there is logged, and the case stays unrecorded, so the slot and the wait
// group are always released.
func finish(ctx context.Context, caseID string, hand func()) {
	defer func() {
		if p := recover(); p != nil {
			log.FromContext(ctx).Error().Any("panic", p).Str("truth_case", caseID).Msg("correctness: recording a run panicked")
		}
	}()
	hand()
}

func evaluate(ctx context.Context, src Sources, c TruthCase) Outcome {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	obs, readErr := observe(pctx, src, c)
	if readErr != nil {
		log.FromContext(ctx).Debug().Err(readErr).Str("truth_case", c.ID).Str("probe", c.Probe).Msg("correctness: probe could not read; the case reads unknown")
	}
	result, detail := Evaluate(obs, readErr, c.Predicate, c.Expected)
	return outcome(c, result, observedText(obs, readErr), detail)
}

func outcome(c TruthCase, result, observed, detail string) Outcome {
	return Outcome{
		CaseID: c.ID, ReportID: c.ReportID, Probe: c.Probe, Field: c.Field, Predicate: c.Predicate,
		Result: result, Observed: observed, Detail: detail, State: c.State,
	}
}
