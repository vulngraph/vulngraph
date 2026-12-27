package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/repocache"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// sbomMaxReadsPerSweep bounds how many SBOMs one sweep asks GitHub for. A
	// read costs a generate request plus up to sbomMaxPolls polls against the
	// installation's hourly budget, which the rest of the sweep draws on too;
	// reading every repository of a large installation in one pass spends it
	// and fails the remainder. Within the bound, sbomReadAllowed stops the
	// reads earlier when the sweep's time or the budget runs short. The
	// repositories not read this sweep are the oldest-read ones of the next.
	sbomMaxReadsPerSweep = 400

	// sbomCallsPerRead is what one read is assumed to cost: the generate
	// request and a couple of polls. sbomBudgetFloorMin and
	// sbomBudgetFloorShare set the REST budget no SBOM read may spend below,
	// which is what the source scan running beside the reads needs.
	sbomCallsPerRead     = 4
	sbomBudgetFloorMin   = 500
	sbomBudgetFloorShare = 5 // a fifth of the window

	// sbomGuaranteedReads is the SBOM reads every pass may start whatever the
	// source scan beside it has spent, down to sbomGuaranteedFloor: the floor
	// protects the source scan, and a scan that spends the window down to it
	// every sweep must not leave every sweep with no SBOM read at all.
	sbomGuaranteedReads = 25
	sbomGuaranteedFloor = 100

	// The time held back at the end of a sweep for the SBOMs that can only be
	// read after the source scan (sbomReserve): a share of what is left when
	// the scan starts, at least two report timeouts and at most
	// sbomReserveMax. Without it a scan that ran to the deadline left none.
	sbomReserveShare = 5
	sbomReserveMax   = 6 * time.Minute

	// A repository whose dependency graph is off (404) is asked again after
	// sbomBackoffNotEnabled, long enough not to spend reads on a setting that
	// rarely changes, short enough to notice when someone turns it on. Any other
	// failed read is asked again after sbomBackoffFailed.
	sbomBackoffNotEnabled = 12 * time.Hour
	sbomBackoffFailed     = time.Hour

	// derivationSBOMState is the stored kind that remembers, per repository,
	// when its SBOM was last asked for and what came of it. It is not a
	// derivation: nothing is re-emitted from it. The store requires a tree SHA,
	// so every state entry carries the same placeholder.
	derivationSBOMState = "sbom_state"
	sbomStateTreeSHA    = "state"

	// coverageNotEnabled is sbom_coverage for a repository whose dependency
	// graph is off. It is not "unknown": no later sweep will read it, and it must
	// not be counted as a repository waiting to be read.
	coverageNotEnabled = "not_enabled"
)

// sbomOutcome is how one repository's SBOM read ended.
type sbomOutcome int

const (
	sbomRead        sbomOutcome = iota // read now, or served from a stored derivation
	sbomRateLimited                    // the installation budget or a secondary limit stopped the read
	sbomNotEnabled                     // 404: the dependency graph is not enabled
	sbomFailed                         // any other failure
	sbomSkipped                        // not attempted: over this sweep's read budget, or cut off
	// sbomBackoff: not attempted, in the retry delay after a failed read. Not a
	// budget: the read failed, and every sweep inside the delay repeats that.
	sbomBackoff
)

// classifySBOMErr buckets a failed read. Only a rate limit leaves the question
// of whether the repository has an SBOM open for the next sweep to settle at
// once; the others are remembered and retried later.
func classifySBOMErr(err error) sbomOutcome {
	var ae *apiError
	switch {
	case errors.Is(err, errRateLimitWait):
		return sbomRateLimited
	case errors.As(err, &ae) && ae.rateLimited:
		return sbomRateLimited
	case errors.As(err, &ae) && ae.status == 404:
		return sbomNotEnabled
	}
	return sbomFailed
}

// sbomRollup counts one sweep's SBOM outcomes. Every non-archived repository is
// counted exactly once; only sbomRead repositories report sbom_coverage complete.
type sbomRollup struct {
	read, rateLimited, notEnabled, failed, skipped, backoff int
}

func (r *sbomRollup) add(o sbomOutcome) {
	switch o {
	case sbomRead:
		r.read++
	case sbomRateLimited:
		r.rateLimited++
	case sbomNotEnabled:
		r.notEnabled++
	case sbomFailed:
		r.failed++
	case sbomSkipped:
		r.skipped++
	case sbomBackoff:
		r.backoff++
	}
}

// unread is how many repositories that can be read have no SBOM from this
// sweep. A repository without the dependency graph is not among them: nothing
// a later sweep does will read it, so counting it would keep every sweep
// partial for good.
func (r sbomRollup) unread() int {
	return r.rateLimited + r.failed + r.skipped + r.backoff
}

// gap reports an unread SBOM no budget explains: a failed read, this sweep's
// or one still in its retry delay.
func (r sbomRollup) gap() bool { return r.failed > 0 || r.backoff > 0 }

// reason is the connector note for a sweep that left readable repositories
// unread, or "" when it read them all. Repositories without the dependency
// graph get a clause of their own.
func (r sbomRollup) reason() string {
	unread := r.unread()
	if unread == 0 {
		return ""
	}
	var causes []string
	for _, c := range []struct {
		n    int
		what string
	}{
		{r.skipped, "deferred to later sweeps by the per-sweep read budget"},
		{r.rateLimited, "stopped by GitHub rate limits"},
		{r.failed, "failed"},
		{r.backoff, "in their retry delay after a failed read"},
	} {
		if c.n > 0 {
			causes = append(causes, fmt.Sprintf("%d %s", c.n, c.what))
		}
	}
	note := fmt.Sprintf("SBOM read for %d of %d readable repositories; %s; the others report sbom_coverage unknown",
		r.read, r.read+unread, strings.Join(causes, ", "))
	if r.notEnabled > 0 {
		note += fmt.Sprintf("; %d more have no dependency graph enabled (sbom_coverage not_enabled) and are not covered", r.notEnabled)
	}
	return note
}

// sbomCarry is a part's sbomRollup as it reaches join, so a split sweep's
// note is one installation-wide count rather than one per batch.
type sbomCarry struct {
	Read        int `json:"read,omitempty"`
	RateLimited int `json:"rate_limited,omitempty"`
	NotEnabled  int `json:"not_enabled,omitempty"`
	Failed      int `json:"failed,omitempty"`
	Skipped     int `json:"skipped,omitempty"`
	Backoff     int `json:"backoff,omitempty"`
}

func (r sbomRollup) carry() *sbomCarry {
	return &sbomCarry{Read: r.read, RateLimited: r.rateLimited, NotEnabled: r.notEnabled, Failed: r.failed, Skipped: r.skipped, Backoff: r.backoff}
}

func (c sbomCarry) rollup() sbomRollup {
	return sbomRollup{read: c.Read, rateLimited: c.RateLimited, notEnabled: c.NotEnabled, failed: c.Failed, skipped: c.Skipped, backoff: c.Backoff}
}

// joinSBOMNotes replaces each part's SBOM note in reasons with one note over
// every part's counts, at the first one's place. A part that carried no
// counts (a carry written before they were carried) leaves the notes as the
// parts wrote them: a total that left it out would understate the gap.
func joinSBOMNotes(reasons []string, parts []*sbomCarry) []string {
	var total sbomRollup
	notes := map[string]bool{}
	for _, c := range parts {
		if c == nil {
			return reasons
		}
		r := c.rollup()
		if note := r.reason(); note != "" {
			notes[note] = true
		}
		total.read += r.read
		total.rateLimited += r.rateLimited
		total.notEnabled += r.notEnabled
		total.failed += r.failed
		total.skipped += r.skipped
		total.backoff += r.backoff
	}
	if len(notes) == 0 {
		return reasons
	}
	out := make([]string, 0, len(reasons))
	placed := false
	for _, reason := range reasons {
		if !notes[reason] {
			out = append(out, reason)
			continue
		}
		if !placed {
			out = append(out, total.reason())
			placed = true
		}
	}
	return out
}

// sbomState is what the store remembers of one repository's last SBOM attempt.
type sbomState struct {
	// At is when the repository was last asked for, successfully or not. It
	// orders the next sweep's reads: never-asked first, then oldest.
	At time.Time `json:"at"`
	// Until is the end of the retry delay of a failed or not-enabled attempt.
	Until time.Time `json:"until"`
	// NotEnabled says the attempt found the dependency graph off, so a repository
	// still inside its delay keeps reporting that instead of "unknown".
	NotEnabled bool `json:"not_enabled,omitempty"`
}

// sbomState returns the stored state of r, or the zero state when there is none
// or the store cannot answer: an unknown repository is asked for first.
func (d derivationCache) sbomState(ctx context.Context, r repo) sbomState {
	if !d.enabled() {
		return sbomState{}
	}
	e, found, err := d.store.Get(ctx, d.connectorID, r.FullName, derivationSBOMState)
	if err != nil || !found {
		return sbomState{}
	}
	var st sbomState
	if err := json.Unmarshal(e.Payload, &st); err != nil {
		return sbomState{}
	}
	return st
}

// putSBOMState records an attempt. Best-effort: losing it only means the
// repository is asked for again sooner than planned.
func (d derivationCache) putSBOMState(ctx context.Context, r repo, st sbomState) {
	if !d.enabled() {
		return
	}
	payload, err := json.Marshal(st)
	if err == nil {
		err = d.store.Put(ctx, repocache.Entry{
			ConnectorID: d.connectorID, Repo: r.FullName, Kind: derivationSBOMState,
			TreeSHA: sbomStateTreeSHA, DefaultBranch: r.DefaultBranch, Version: derivationVersion, Payload: payload,
		})
	}
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("repo", r.FullName).
			Msg("github: sbom attempt not recorded — the repository may be asked for again sooner")
	}
}

// sbomReadAllowed reports whether one more SBOM read may start, started reads
// into this pass: the sweep has time to finish it (a report may take
// sbomReportTimeout), and the token's REST budget, as last seen, stays above
// its floor once the read is paid for. The first sbomGuaranteedReads of a pass
// keep only sbomGuaranteedFloor. A budget no response has reported yet does
// not stop a read.
func sbomReadAllowed(ctx context.Context, token string, started int) bool {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < sbomReportTimeout {
		return false
	}
	known, remaining, limit := getRateState(token).budget()
	if !known {
		return true
	}
	floor := max(sbomBudgetFloorMin, limit/sbomBudgetFloorShare)
	if started < sbomGuaranteedReads {
		floor = sbomGuaranteedFloor
	}
	return remaining-sbomCallsPerRead > floor
}

// sbomReserve is when the source scan must stop so the SBOM reads that wait
// for it keep their own share of the sweep, and false when the sweep has no
// deadline or too little time left to split.
func sbomReserve(ctx context.Context, now time.Time) (time.Time, bool) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return time.Time{}, false
	}
	left := deadline.Sub(now)
	reserve := min(max(left/sbomReserveShare, 2*sbomReportTimeout), sbomReserveMax)
	if left < 2*reserve {
		return time.Time{}, false
	}
	return deadline.Add(-reserve), true
}

// sbomCandidate is a repository whose SBOM has to be read from GitHub.
type sbomCandidate struct {
	repo        repo
	lastAttempt time.Time
}

// planSBOMReads splits the candidates into the budget oldest-attempt-first
// (never-attempted before any attempted) and the rest, which wait for a later
// sweep. A budget below one reads nothing.
func planSBOMReads(candidates []sbomCandidate, budget int) (read, deferred []repo) {
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if !a.lastAttempt.Equal(b.lastAttempt) {
			return a.lastAttempt.Before(b.lastAttempt)
		}
		return a.repo.FullName < b.repo.FullName
	})
	for i, c := range candidates {
		if i < budget {
			read = append(read, c.repo)
		} else {
			deferred = append(deferred, c.repo)
		}
	}
	return read, deferred
}
