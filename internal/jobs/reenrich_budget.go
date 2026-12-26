package jobs

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
)

// The re-enrichment pass is the only producer that re-scores a finding just
// because enrichcache.LogicVersion moved (the drift sweep skips a logic-only
// miss: EnrichWorker.logicOnlyStale), so its budget is the whole cost of a
// logic bump: a flat, small share of enrichment however large the corpus, at
// the price of a longer pass. Without it a bump re-scored the corpus in one
// wave that saturated ClickHouse and delayed change-driven scoring.

// ErrInvalidReenrichRate is returned for a REENRICH_FINDINGS_PER_MINUTE value
// that is not an integer from MinReenrichPerMinute to MaxReenrichPerMinute.
var ErrInvalidReenrichRate = errors.New("jobs: invalid REENRICH_FINDINGS_PER_MINUTE")

const (
	// DefaultReenrichPerMinute is the pass's pacing before it was
	// configurable (1,150 findings every five minutes), and what
	// TestReenrichPacingDrainsEachRoundAndFinishesWithinADay sizes against:
	// a fraction of one enrich worker pool's pessimistic drain, and a
	// reenrichCorpusHigh corpus inside a day.
	DefaultReenrichPerMinute = 230
	MinReenrichPerMinute     = 1
	// MaxReenrichPerMinute keeps one round below reenrichQueueCeiling, so a
	// round can never fill the backlog its own backpressure check measures.
	MaxReenrichPerMinute = 1_500
)

// ParseReenrichRate resolves REENRICH_FINDINGS_PER_MINUTE. Unset or blank is
// DefaultReenrichPerMinute; anything else must be an integer in range, never
// clamped.
func ParseReenrichRate(setting string) (int, error) {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return DefaultReenrichPerMinute, nil
	}
	n, err := strconv.Atoi(setting)
	if err != nil || n < MinReenrichPerMinute || n > MaxReenrichPerMinute {
		return 0, fmt.Errorf("%w: %q is not an integer from %d to %d", ErrInvalidReenrichRate, setting,
			MinReenrichPerMinute, MaxReenrichPerMinute)
	}
	return n, nil
}

// reenrichChunkFor is how many findings one round admits at perMinute: the
// rate over one round delay. Zero (a worker built without a rate) is the
// default rate.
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
// pass did not reach.
func reenrichMaxRoundsFor(chunk int) int {
	return 3 * (reenrichCorpusHigh/chunk + 1)
}

// reenrichUrgentBands are walked first, in this order, over the findings the
// cache records under an older logic version: the bands a person acts on get
// the new logic within minutes of a bump, never behind the id-ordered corpus.
// The band is the stored (old-logic) verdict's, the only one there is yet.
var reenrichUrgentBands = []string{string(enrich.BandPage), string(enrich.BandHigh)}

// nextUrgentBand is the band walked after band, or "" when band is the last.
func nextUrgentBand(band string) string {
	for i, b := range reenrichUrgentBands {
		if b == band && i+1 < len(reenrichUrgentBands) {
			return reenrichUrgentBands[i+1]
		}
	}
	return ""
}
