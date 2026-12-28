package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Summary is an aggregate count of current open findings for the overview dashboard:
// the total, plus a breakdown by raw severity and by enriched score band. Unlike
// the paginated list, it counts every matching finding, not just a page.
type Summary struct {
	Total      int
	BySeverity map[Severity]int
	ByBand     map[string]int // keyed by enrich band; unenriched findings (empty band) are excluded
	// Unenriched counts the open findings with no band yet (score 0, awaiting
	// enrichment): Total minus the banded findings, computed here so the UI and
	// the MCP tool report one number.
	Unenriched int
	// ByOwner and ByEnvironment are the findings list's owner/environment facets.
	// ByOwner is keyed by owner team, with OwnerUnowned for findings resolved to
	// nobody and "" for findings whose owner has not been resolved yet — kept as
	// its own bucket so the backlog is visible rather than folded into either.
	// ByEnvironment is keyed by prod|staging|dev|unknown, "" likewise unstamped.
	ByOwner          map[string]int
	OwnerConfigKnown bool
	ByEnvironment    map[string]int
	// ByMustFixClass counts open findings per must-fix class; "" is the
	// findings with no class (never enriched, or the classifier failed open on
	// missing evidence), kept so an empty must-fix list can say how much was
	// never classed instead of reading as an all-clear.
	ByMustFixClass map[string]int
	// QuickWins counts open findings classed safe to fix in the pipeline band
	// or above: the Findings Quick wins tab (safe=true, min_score pipeline).
	QuickWins int
	// RuntimeAlerts counts the open alert-only findings (ADR 103). They are
	// alerts, not findings to fix, so the counts above leave them out.
	RuntimeAlerts int
	// StaleLogic counts the findings still serving a verdict computed under an
	// older enrichment logic version; nil when it was not read, never 0.
	StaleLogic *int
	// ComputedAt is when the counts were read from storage. The service sets
	// it; a snapshot may be served for a short time after (summary_snapshot.go).
	ComputedAt time.Time
}

// summaryOpenFindings counts current open findings grouped by severity, score
// band, owner and environment. The inner GROUP BY (source, id) collapses
// ReplacingMergeTree versions via argMax, not FINAL — a source-filtered FINAL
// full-scans the table (skip indexes don't apply under FINAL; CLAUDE.md).
// HAVING drops resolved findings: a fixed issue must not linger in the
// dashboard counts. %s is the optional pre-aggregation source filter (source is
// baked into the deterministic finding ID, so it cannot differ across versions).
//
// band/owner/env come from a full-table latest-row finding_enrichment read
// (its replacement key is id), avoiding a second per-ID aggregation. Finding
// rows still collapse by (source, id) before resolution filtering. The LEFT
// JOIN's unmatched side reads back "" under
// join_use_nulls=0 (the ClickHouse default) — the never-enriched sentinel each bucket keeps.
// The owner key folds owner_source into the team: "none" becomes OwnerUnowned
// so "unowned" and "not yet resolved" never share a bucket. The outer GROUP BY
// is over four low-cardinality keys (owner teams number in the tens to
// hundreds), so its state stays small at any corpus size.
const summaryOpenFindings = `SELECT sev, band, owner, env, mfc, safe, counted, count()
	FROM (
		SELECT legacy.sev AS sev, fe.band AS band, fe.owner AS owner, fe.env AS env, fe.mfc AS mfc, fe.safe AS safe, legacy.counted AS counted
		FROM (
			SELECT id,
				toUInt8(` + NotAlertOnlyCond + `) AS counted,
				argMax(severity, synced_at)   AS sev,
				argMax(resolved_at, synced_at) AS resolved_at
			FROM findings
			%s
			GROUP BY source, id
			HAVING resolved_at < toDateTime('2000-01-01 00:00:00')
		) legacy
		LEFT JOIN (
			SELECT id, score_band AS band,
				if(owner_source = 'none', '` + OwnerUnowned + `', owner_team) AS owner,
				environment AS env, must_fix_class AS mfc, toUInt8(safety_class = 'safe') AS safe
			FROM finding_enrichment FINAL
		) fe ON legacy.id = fe.id
	)
	GROUP BY sev, band, owner, env, mfc, safe, counted`

// Summary counts current open findings, grouped by severity, score band, owner
// and environment. Filter.Source narrows it; other Filter fields are ignored (a
// severity breakdown filtered by severity is meaningless).
func (r *CHRepo) Summary(ctx context.Context, f Filter) (Summary, error) {
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	qCtx = r.withOverviewBudget(qCtx, 512<<20)
	if f.Source == "" {
		qCtx = r.ch.WithQuerySettings(qCtx, map[string]any{
			"join_algorithm":                       "full_sorting_merge",
			"max_bytes_before_external_sort":       128 << 20,
			"max_bytes_ratio_before_external_sort": 0,
		})
	}

	query := summaryLatestRows
	var args []any
	if f.Source != "" {
		query = fmt.Sprintf(summaryOpenFindings, "WHERE source = ?")
		args = append(args, f.Source)
	} else {
		// The estate-wide join can exceed the query memory limit building a
		// hash table for all enrichment rows. Bound sorting and allow spill.
		qCtx = r.ch.WithQuerySettings(qCtx, map[string]any{
			"join_algorithm":                       "full_sorting_merge",
			"max_bytes_before_external_sort":       128 << 20,
			"max_bytes_ratio_before_external_sort": 0,
		})
	}

	s := newSummary()
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				sev, band, owner, env, mfc string
				safe, counted              uint8
				n                          uint64 // count() is UInt64; downcast explicitly (CLAUDE.md)
			)
			if err := rows.Scan(&sev, &band, &owner, &env, &mfc, &safe, &counted, &n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			if counted == 0 {
				s.RuntimeAlerts += int(n)
				continue
			}
			s.add(Severity(sev), band, owner, env, mfc, safe != 0, int(n))
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return Summary{}, fmt.Errorf("Summary: %w", err)
	}
	return s, nil
}

// quickWinBand reports whether a score band is at or above the pipeline band,
// the Quick wins tab's score floor.
func quickWinBand(band string) bool {
	return band == "page" || band == "high" || band == "pipeline"
}

func newSummary() Summary {
	return Summary{
		BySeverity: map[Severity]int{}, ByBand: map[string]int{},
		ByOwner: map[string]int{}, ByEnvironment: map[string]int{}, ByMustFixClass: map[string]int{},
	}
}

// add folds one grouped count into every breakdown.
func (s *Summary) add(sev Severity, band, owner, env, mustFixClass string, safe bool, n int) {
	s.Total += n
	s.BySeverity[sev] += n
	if band != "" {
		s.ByBand[band] += n
	} else {
		s.Unenriched += n
	}
	s.ByOwner[owner] += n
	s.ByEnvironment[env] += n
	s.ByMustFixClass[mustFixClass] += n
	if safe && quickWinBand(band) {
		s.QuickWins += n
	}
}

// Summary reports aggregate counts of current findings for the overview. The
// result is a shared snapshot stamped with ComputedAt; callers must not mutate
// its maps.
func (s *Service) Summary(ctx context.Context, f Filter) (Summary, error) {
	sum, err := s.summaries.get(ctx, f.Source, func(ctx context.Context) (Summary, error) {
		sum, err := s.repo.Summary(ctx, Filter{Source: f.Source})
		if err != nil || s.stale == nil || f.Source != "" {
			// The count is estate-wide: a source-scoped summary does not carry it.
			return sum, err
		}
		if n, serr := s.stale.StaleLogic(ctx); serr != nil {
			log.FromContext(ctx).Warn().Err(serr).Msg("finding summary: stale-logic count unread")
		} else {
			sum.StaleLogic = &n
		}
		return sum, nil
	})
	if err != nil {
		return Summary{}, fmt.Errorf("Summary: %w", err)
	}
	return s.foldOwners(ctx, sum), nil
}
