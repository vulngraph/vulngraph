package jobs

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
)

// The re-enrichment pass is the only producer that re-scores a finding just
// because enrichcache.LogicVersion moved (the drift sweep skips a logic-only
// miss: EnrichWorker.logicOnlyStale), so its budget is the whole cost of a
// logic bump. Without one a bump re-scored the corpus in one wave that
// saturated ClickHouse and delayed change-driven scoring. A fixed low budget
// has the opposite failure: a fix that RAISES severities reaches the corpus a
// day late. So each round runs at the ceiling while change-driven work is idle
// and drops to the floor while it waits.

// ErrInvalidReenrichRate is returned for a REENRICH_FINDINGS_PER_MINUTE or
// REENRICH_FINDINGS_PER_MINUTE_MAX value that is not an integer from
// MinReenrichPerMinute to MaxReenrichPerMinute, or a ceiling below the floor.
var ErrInvalidReenrichRate = errors.New("jobs: invalid REENRICH_FINDINGS_PER_MINUTE")

const (
	// DefaultReenrichPerMinute is the floor: the pass's pacing before it was
	// configurable (1,150 findings every five minutes), and what
	// TestReenrichPacingDrainsEachRoundAndFinishesWithinADay sizes against.
	DefaultReenrichPerMinute = 230
	// DefaultReenrichMaxPerMinute is the ceiling a round uses while
	// change-driven work is idle: a 250,000-finding corpus in about four hours.
	DefaultReenrichMaxPerMinute = 1_000
	MinReenrichPerMinute        = 1
	// MaxReenrichPerMinute keeps one round's own admission (the rate over
	// reenrichRoundDelay, 7,500) below reenrichQueueCeiling. It does not bound
	// the backlog the round joins; the ceiling check before the round does.
	MaxReenrichPerMinute = 1_500
)

// The change-driven backlog below which the pass runs at its ceiling: fewer
// rows at the default priority than this, the oldest waiting less than
// reenrichIdleFreshAge.
const (
	reenrichIdleFreshRows = 1_000
	reenrichIdleFreshAge  = time.Minute
)

// ParseReenrichRates resolves REENRICH_FINDINGS_PER_MINUTE (the floor) and
// REENRICH_FINDINGS_PER_MINUTE_MAX (the ceiling). Unset or blank is the
// default (an unset ceiling is never below the floor); anything else must be
// an integer in range, never clamped, and the ceiling at least the floor.
func ParseReenrichRates(floorSetting, ceilingSetting string) (floor, ceiling int, err error) {
	floor, err = parseReenrichRate("REENRICH_FINDINGS_PER_MINUTE", floorSetting, DefaultReenrichPerMinute)
	if err != nil {
		return 0, 0, err
	}
	ceiling, err = parseReenrichRate("REENRICH_FINDINGS_PER_MINUTE_MAX", ceilingSetting, max(DefaultReenrichMaxPerMinute, floor))
	if err != nil {
		return 0, 0, err
	}
	if ceiling < floor {
		return 0, 0, fmt.Errorf("%w: REENRICH_FINDINGS_PER_MINUTE_MAX %d is below REENRICH_FINDINGS_PER_MINUTE %d",
			ErrInvalidReenrichRate, ceiling, floor)
	}
	return floor, ceiling, nil
}

func parseReenrichRate(name, setting string, unset int) (int, error) {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return unset, nil
	}
	n, err := strconv.Atoi(setting)
	if err != nil || n < MinReenrichPerMinute || n > MaxReenrichPerMinute {
		return 0, fmt.Errorf("%w: %s %q is not an integer from %d to %d", ErrInvalidReenrichRate, name, setting,
			MinReenrichPerMinute, MaxReenrichPerMinute)
	}
	return n, nil
}

// floor and ceiling are the worker's rates; zero (a worker built without
// them) is the default.
func (w *ReenrichWorker) floor() int {
	if w.perMinute <= 0 {
		return DefaultReenrichPerMinute
	}
	return w.perMinute
}

func (w *ReenrichWorker) ceiling() int {
	if w.maxPerMinute <= 0 {
		return max(DefaultReenrichMaxPerMinute, w.floor())
	}
	return max(w.maxPerMinute, w.floor())
}

// rate is this round's budget and why: the ceiling while change-driven work is
// idle, the floor while it waits. An unread or unmeasured backlog is not idle.
func (w *ReenrichWorker) rate(ctx context.Context, queue reenrichQueue) (int, string) {
	if queue == nil {
		return w.floor(), "unmeasured"
	}
	fresh, known, err := queue.fresh(ctx)
	switch {
	case err != nil:
		return w.floor(), "unread"
	case !known:
		return w.floor(), "unmeasured"
	case fresh.Rows >= reenrichIdleFreshRows || fresh.OldestAge >= reenrichIdleFreshAge:
		return w.floor(), "change_work_waiting"
	}
	return w.ceiling(), "idle"
}

// reenrichChunkFor is how many findings one round admits at perMinute: the
// rate over one round delay. Zero is the default floor.
func reenrichChunkFor(perMinute int) int {
	if perMinute <= 0 {
		perMinute = DefaultReenrichPerMinute
	}
	return perMinute * int(reenrichRoundDelay/time.Minute)
}

// reenrichMaxRoundsFor backstops a finding that never stamps enriched_at — a
// permanently failing enrich would otherwise make the pass loop forever, since
// rounds terminate on "nothing left older than the cutoff". Derived from the
// corpus size and the chunk with real headroom rather than a hand-picked
// constant, since a tight margin turns this into a coin flip on whether the
// pass converges at all. Aborting is not a soft failure: it leaves the new
// enrichcache.LogicVersion unapplied to whatever fraction of the corpus the
// pass did not reach (ReenrichTriggerWorker starts another pass).
func reenrichMaxRoundsFor(chunk int) int {
	return 3 * (reenrichCorpusHigh/chunk + 1)
}

// The walks a pass makes before the corpus, after the known-exploited one
// (ReenrichAllArgs.Urgent): the bump's declared hot scope, then the stale
// findings whose stored (old-logic) verdict is in the page band, then high.
// They are small, so they are admitted even over a deep backlog.
const reenrichPhaseHot = "hot"

var reenrichUrgentBands = []string{string(enrich.BandPage), string(enrich.BandHigh)}

// hotScope is the bump's declared scope; hot replaces it in tests.
func (w *ReenrichWorker) hotScope() enrichcache.HotScope {
	if w.hot != nil {
		return *w.hot
	}
	return enrichcache.LogicVersionHotScope()
}

// urgentPhases are the walks after the KEV one, in order: the hot scope when
// one is declared, and the bands when there is a cache to read them from.
func (w *ReenrichWorker) urgentPhases() []string {
	var out []string
	if !w.hotScope().Empty() {
		out = append(out, reenrichPhaseHot)
	}
	if w.cache != nil {
		out = append(out, reenrichUrgentBands...)
	}
	return out
}

// nextUrgentPhase is the walk after cur ("" is the KEV walk), false after the
// last one.
func (w *ReenrichWorker) nextUrgentPhase(cur string) (string, bool) {
	phases := w.urgentPhases()
	if cur == "" {
		return firstOf(phases)
	}
	for i, p := range phases {
		if p == cur && i+1 < len(phases) {
			return phases[i+1], true
		}
	}
	return "", false
}

func firstOf(s []string) (string, bool) {
	if len(s) == 0 {
		return "", false
	}
	return s[0], true
}
