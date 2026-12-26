package finding

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// distinctCheckIDs lists unique check_ids with at least one currently OPEN
// finding whose evidence is not PROVABLY GONE, optionally scoped by source,
// each with whether that finding is a SourceIaC declaration (declared = 1) or
// an observation of live state (declared = 0); a check can appear once each way.
// This feeds compliance.Service.Compute (a control fails iff one of its
// check_ids appears here) — without the liveness gate below, a control could
// report Failing forever on an open finding whose only asset is a long-dead,
// unpurged k8s_pod/container/k8s_job that deletion reconciliation never
// reaches for that connector.
//
// Inner GROUP BY on (source, id) collapses RMT versions via argMax without
// FINAL (skip indexes are ignored under FINAL — house rule); the resolved_at
// filter excludes findings that have since cleared — otherwise a check_id
// lingers here (and its compliance control stays "failing") forever once
// collapsed.
//
// Liveness gate: reuses asset.EphemeralLivenessCond VERBATIM — the single
// definition of "is this resource still there" — rather than a second,
// subtly different filter. It is embedded the same way
// finding.costAtRiskFrom already embeds asset.InventoryReadCond (risk.go), so
// this is not a new cross-layer dependency. The corpses subquery reproduces
// asset.optimize.go's verifiedExpiredEphemeralIDs shape exactly (argMax
// type/last_seen aliased to asset_type/latest_seen, then RE-PROJECTED as
// type/last_seen immediately before the WHERE that reads them) because
// EphemeralLivenessCond's `type`/`last_seen` references must resolve against
// THAT projection, not any outer scope's same-named columns — the shadowing
// bug documented at asset/repo.go's EphemeralLivenessCond comment.
//
// This must tell three states apart (the "unmeasured is not zero" concern):
//
//  1. Evidence on a LIVE asset, or on any non-gated type (cloud resource types
//     are never gated because a stale row there is far more often broken
//     collection than deletion) — the finding stays in `open_findings`'s
//     result and its check_id fails. Correct: this is real, current evidence.
//  2. Evidence existed but the asset is PROVABLY gone — a matching `assets` row
//     was found AND EphemeralLivenessCond is false for it — excluded via
//     `resource_id NOT IN (verified corpses)`. Its check_id no longer fails
//     on this evidence.
//  3. UNKNOWN liveness — no `assets` row matches resource_id at all (blank
//     resource_id, never synced, or a fully purged account), or the query
//     errors outright. The unknown case is handled by NOT excluding the
//     finding: only a MATCHED, VERIFIED-DEAD row can appear in the corpses
//     subquery, so an unknown asset behaves like a live one — unmeasured
//     evidence can only push a control toward Failing, never silently toward
//     Passing. A query error surfaces as a Go error from OpenCheckIDs,
//     which compliance.Service.Compute propagates rather than returning a
//     partial []string, reaching the handler as a 500 — never a 200 that
//     quietly cleared a control.
const distinctCheckIDs = openFindingsCTE + `
	SELECT DISTINCT check_id, source = '` + SourceIaC + `' AS declared FROM open_findings
	WHERE resource_id = '' OR ` + notVerifiedDead

// Filter candidate identities before grouping, then apply mutable check and
// lifecycle conditions to the winning version of each (source, id).
//
// LIMIT 1 BY reads the winning row in table order (source, id) and keeps no
// per-finding aggregate state, unlike argMax over a tuple of strings, which
// is the larger part of this read's memory on a popular check.
//
// An alert-only finding is never compliance or check evidence: its check id
// carries a rule name a runtime events key chose (ADR 103).
//
// id and severity are carried for OpenGradeCounts, which joins the enrichment
// score band by id and counts the graded severity.
const openFindingsCTE = `WITH open_findings AS (
		SELECT source, id, check_id, resource_id, severity FROM (
			SELECT source, id, check_id, resource_id, severity, resolved_at FROM findings %s
			ORDER BY source, id, synced_at DESC LIMIT 1 BY source, id
		)
		WHERE resolved_at < toDateTime('2000-01-01 00:00:00') AND ` + NotAlertOnlyCond + ` AND %s
	)`

// checkCandidates narrows the read to findings that have ever carried one of
// the checks. The hash set costs 8 bytes per finding where the (source, id)
// strings cost several times that; a collision only admits one more candidate,
// which the current-version condition then rejects.
const checkCandidates = "WHERE cityHash64(source,id) IN (SELECT cityHash64(source,id) FROM findings WHERE %s)"

// notVerifiedDead keeps a resource unless a matched assets row proves it
// gone (state 2 above); an unmatched resource stays evidence (state 3).
const notVerifiedDead = `resource_id NOT IN (
		SELECT id FROM (
			SELECT id, asset_type AS type, latest_seen AS last_seen FROM (
				SELECT id, argMax(type, synced_at) AS asset_type, max(last_seen) AS latest_seen
				FROM assets
				WHERE id IN (SELECT resource_id FROM open_findings WHERE resource_id != '')
				GROUP BY id
			)
		) WHERE NOT (` + asset.EphemeralLivenessCond + `)
	)`

// OpenCheckIDs returns the check_ids with at least one current finding, split
// into live and declared (SourceIaC) evidence. source="" means all sources.
func (r *CHRepo) OpenCheckIDs(ctx context.Context, source string, excl []ExcludedScope) (OpenChecks, error) {
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	innerWhere := ""
	var args []any
	if source != "" {
		innerWhere = "WHERE source = ?"
		args = append(args, source)
	}
	query, args, err := excluding(fmt.Sprintf(distinctCheckIDs, innerWhere, "check_id != ''"), args, excl)
	if err != nil {
		return OpenChecks{}, fmt.Errorf("OpenCheckIDs: %w", err)
	}

	var out OpenChecks
	err = r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			var declared bool
			if err := rows.Scan(&id, &declared); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			if declared {
				out.Declared = append(out.Declared, id)
			} else {
				out.Live = append(out.Live, id)
			}
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return OpenChecks{}, fmt.Errorf("OpenCheckIDs: %w", err)
	}
	return out, nil
}

// A former check match identifies a candidate, but only its current version
// can contribute a resource to the systemic score.
var countByCheckID = fmt.Sprintf(openFindingsCTE,
	"WHERE source = ? AND cityHash64(id) IN (SELECT cityHash64(id) FROM findings WHERE source = ? AND check_id = ?)",
	"check_id = ?") + ` SELECT uniqExact(resource_id) FROM open_findings WHERE resource_id != ''`

// CountByCheckID returns the number of distinct resources that currently have
// a finding with the given check_id and source. Used by the CrossCluster enrich
// source to detect systemic issues without loading all findings into Go memory.
func (r *CHRepo) CountByCheckID(ctx context.Context, source, checkID string) (int, error) {
	if source == "" || checkID == "" {
		return 0, nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var n uint64
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		if rows.Next() {
			return rows.Scan(&n)
		}
		return nil
	}, countByCheckID, source, source, checkID, checkID)
	if err != nil {
		return 0, fmt.Errorf("CountByCheckID: %w", err)
	}
	return int(n), nil
}

// countsByCheckIDsQuery is countByCheckID for many checks of one source at
// once: each check's count is the same distinct current open resources.
// placeholders is a db.CHIn list, bound twice after the source twice.
func countsByCheckIDsQuery(placeholders string) string {
	return fmt.Sprintf(openFindingsCTE,
		"WHERE source = ? AND cityHash64(id) IN (SELECT cityHash64(id) FROM findings WHERE source = ? AND check_id IN ("+placeholders+"))",
		"check_id IN ("+placeholders+")") +
		` SELECT check_id, uniqExact(resource_id) FROM open_findings WHERE resource_id != '' GROUP BY check_id`
}

// countsByCheckIDsBatch bounds the checks one CountsByCheckIDs query counts.
const countsByCheckIDsBatch = 32

// CountsByCheckIDs is CountByCheckID for many check ids of one source, at
// most countsByCheckIDsBatch checks a read. A check with no current open
// resource is 0.
func (r *CHRepo) CountsByCheckIDs(ctx context.Context, source string, checkIDs []string) (map[string]int, error) {
	out := make(map[string]int, len(checkIDs))
	if source == "" {
		for _, c := range checkIDs {
			out[c] = 0
		}
		return out, nil
	}
	// Each query holds the union of its checks' candidate sets in memory, and
	// the client semaphore bounds query count, not bytes: a few checks a query.
	var batches [][]string
	for chunk := range slices.Chunk(checkIDs, countsByCheckIDsBatch) {
		b, err := dbutil.CHStringBatches(chunk)
		if err != nil {
			return nil, fmt.Errorf("CountsByCheckIDs: %w", err)
		}
		batches = append(batches, b...)
	}
	for _, batch := range batches {
		placeholders, ids := dbutil.CHIn(batch)
		args := append([]any{source, source}, ids...)
		args = append(args, ids...)
		qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := r.ch.Select(qCtx, func(rows driver.Rows) error {
			for rows.Next() {
				var (
					check string
					n     uint64
				)
				if err := rows.Scan(&check, &n); err != nil {
					return fmt.Errorf("scan: %w", err)
				}
				out[check] = int(n)
			}
			return rows.Err()
		}, countsByCheckIDsQuery(placeholders), args...)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("CountsByCheckIDs: %w", err)
		}
		for _, c := range batch {
			if _, ok := out[c]; !ok {
				out[c] = 0
			}
		}
	}
	return out, nil
}
