package graphstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// signalRefreshMaxRows is the most node rows one in-place signal refresh writes.
//
// The write holds the lock that every graph read waits on, and it runs inside
// the serving database's buffer pool. A refresh that touches a large share of a
// large graph blocks readers past their deadlines and can exhaust that pool.
// Above this limit the caller builds a replacement graph instead, which
// readers do not wait on. The limit keeps the hold well under a second.
const signalRefreshMaxRows = 10_000

// errSignalRefreshTooLarge reports a refresh refused before any write. The
// live graph and the latched digest are untouched.
var errSignalRefreshTooLarge = errors.New("graphstore: signal refresh exceeds the in-place row limit")

// SignalGeneration identifies the node signals (exposure, internet reach,
// privilege-escalation count) that NodeSignals currently serves. Two equal
// readings with ok=true mean no reader between them can have been served a
// different value for any node.
//
// It moves twice around every change: before the graph or its signal columns
// are replaced, and again once the signal cache holds the new values. A reader
// that starts inside that window therefore sees a generation that will move
// again, never one that already describes the finished state.
//
// The value is process state: it is only comparable within one worker run.
func (s *Service) SignalGeneration() (generation uint64, ok bool) {
	return s.signalGen.Load(), s.Ready()
}

// RefreshSignals updates finding-derived signal columns in the live in-memory graph and
// refreshes the in-memory caches without a full topology rebuild. Called by
// SyncIfLoadSetChanged when the load-set marker shows no write since the load
// set was last read.
//
// Signal refresh is safe to call concurrently with read queries: the write lock is
// held only for the graph engine SET operations, not for the ClickHouse read. The
// hold is unmeasured and grows with the loaded node count; a hold over 200ms is
// logged with lock_held.
func (s *Service) RefreshSignals(ctx context.Context, signals SignalSource) error {
	return s.runGraphWork(ctx, func(ctx context.Context) error { return s.refreshSignals(ctx, signals) })
}

func (s *Service) refreshSignals(ctx context.Context, signals SignalSource) error {
	s.writerMu.Lock()
	defer s.writerMu.Unlock()
	if signals == nil || !s.synced.Load() {
		return nil
	}
	sigByResource, err := signals.SignalsByResource(ctx)
	if err != nil {
		return fmt.Errorf("RefreshSignals: %w", err)
	}
	if sigByResource == nil {
		sigByResource = map[string]NodeSignals{}
	}
	return s.applySignals(ctx, sigByResource)
}

// applySignals is RefreshSignals over an already-loaded rollup. Separate so the
// load-digest gate in SyncFromSources — which has just read the rollup itself — can
// take the cheap path without a second ClickHouse read.
//
// Any label write that fails fails the whole refresh and drops the latched load
// digest: the graph may now hold a mix of old and new signals, so the next sweep
// must not compare against a digest that claims either set.
func (s *Service) applySignals(ctx context.Context, sigByResource map[string]NodeSignals) error {
	logger := log.FromContext(ctx)
	start := time.Now()

	ov, _, _ := s.lastReach()
	rows, count, err := s.changedSignalRows(sigByResource, ov)
	if err != nil {
		s.beginSignalChange()
		s.signalsDirty = true
		s.rebaseSignalsDigest(0, false)
		return fmt.Errorf("RefreshSignals: %w", err)
	}
	s.lastSignalRows.Store(int64(count))
	s.lastSignalLockNS.Store(0)
	// The rollup also feeds readers that fall back to ClickHouse for a node the
	// graph does not hold, so a moved rollup counts even with no row to write.
	rollup := signalsDigest(sigByResource)
	prev := s.lastDigest.Load()
	moved := count > 0 || s.signalsDirty || prev == nil || prev.Signals != rollup
	if moved {
		s.beginSignalChange()
	}
	if count > s.signalRowLimit() {
		return fmt.Errorf("RefreshSignals: %d changed rows: %w", count, errSignalRefreshTooLarge)
	}

	// Prepare deltas before taking the read-blocking lock, then write only the
	// changed nodes to their actual labels. writerMu keeps this baseline stable.
	s.mu.Lock()
	lockStart := time.Now()
	if s.db == nil {
		s.mu.Unlock()
		return ErrEngineUnavailable
	}
	var writeErrs []error
	if count > 0 {
		wc, err := s.db.Writer()
		if err != nil {
			writeErrs = append(writeErrs, err)
		} else {
			for _, label := range signalRefreshLabels() {
				if len(rows[label]) == 0 {
					continue
				}
				if err := ctx.Err(); err != nil {
					writeErrs = append(writeErrs, err)
					break
				}
				if uErr := wc.SetNodeColumns(label, signalRefreshCols[label], rows[label]); uErr != nil {
					writeErrs = append(writeErrs, fmt.Errorf("%s: %w", label, uErr))
				}
			}
			wc.Close()
		}
	}
	lockElapsed := time.Since(lockStart)
	s.mu.Unlock()
	s.lastSignalLockNS.Store(int64(lockElapsed))
	if lockElapsed > 200*time.Millisecond {
		logger.Warn().Dur("lock_held", lockElapsed).Msg("graphstore: RefreshSignals write lock held longer than expected")
	}
	if len(writeErrs) > 0 {
		s.signalsDirty = true
		s.rebaseSignalsDigest(0, false)
		return fmt.Errorf("RefreshSignals: label write: %w", errors.Join(writeErrs...))
	}
	s.rebaseSignalsDigest(rollup, true)

	// Refresh caches outside the write lock — new entries from the updated graph.
	// Topology (and thus reach) is unchanged here, so prewarmSignalCache overlays
	// the reach map stashed by the last topology build rather than the poisoned
	// zero-value InternetHops from the signal rollup.
	if s.signalsDirty {
		s.prewarmSignalCache(sigByResource)
	} else {
		s.refreshSignalCache(sigByResource)
	}
	s.resetSignalBaseline(sigByResource)
	if moved {
		s.endSignalChange()
	}

	logger.Info().
		Dur("elapsed", time.Since(start)).
		Int("signals", len(sigByResource)).
		Int("rows", count).
		Msg("graphstore: signals refreshed (no topology rebuild)")
	return nil
}

// signalRowLimit is signalRefreshMaxRows unless a test lowered it.
func (s *Service) signalRowLimit() int {
	if s.signalRowLimitOverride > 0 {
		return s.signalRowLimitOverride
	}
	return signalRefreshMaxRows
}

// toxic is the node's toxic_combo, computed by the caller from the reach overlay
// and the whole rollup (reachOverlay.toxicCombo) — it is not a function of sig.
func signalRow(id string, sig NodeSignals, toxic bool) map[string]any {
	// epss_score is only meaningful alongside a CVE — appendNodeValues zeroes it
	// the same way on a full load, and signalsDigest hashes it the same way.
	epss := float64(0)
	if sig.CveID != "" {
		epss = sig.EPSSScore
	}
	return map[string]any{
		"id":            id,
		"has_kev":       boolToInt32(sig.HasKEV),
		"exploitable":   boolToInt32(sig.Exploitable),
		"toxic_combo":   boolToInt32(toxic),
		"max_score":     int32(sig.MaxScore),     //nolint:gosec
		"privesc_count": int32(sig.PrivescCount), //nolint:gosec
		// Package's `score` column holds sig.MaxScore, NOT asset.RiskScore — see
		// signalRefreshCols. cve_id/epss_score are Package-only.
		"score":      int32(sig.MaxScore), //nolint:gosec
		"cve_id":     sig.CveID,
		"epss_score": epss,
	}
}

// rebaseSignalsDigest keeps the latched load digest truthful after a signal write.
// RefreshSignals writes signals outside SyncFromSources, so without this the
// latched Signals half would still describe the PREVIOUS rollup: a later sweep
// whose rollup reverted to it would match, take the no-op path, and keep serving
// the refreshed values. On success only the Signals half moves — Topo and Scores
// are copied from *prev, whose latch already carried the scoresApplied proof.
// On failure nothing is latched, so the next sweep rebuilds.
func (s *Service) rebaseSignalsDigest(signals uint64, applied bool) {
	prev := s.lastDigest.Load()
	if prev == nil {
		return
	}
	if !applied {
		s.lastDigest.Store(nil)
		return
	}
	next := *prev
	next.Signals = signals
	s.lastDigest.Store(&next)
}

func boolToInt32(b bool) int32 {
	if b {
		return 1
	}
	return 0
}
