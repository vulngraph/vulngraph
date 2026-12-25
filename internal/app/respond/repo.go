package respond

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"golang.org/x/sync/errgroup"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/db"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	insertAudit = `INSERT INTO audit_events (id, ts, actor, action, target_type, target_id, details)`

	selectAudit = `SELECT id, ts, actor, action, target_type, target_id, details
		FROM audit_events ORDER BY ts DESC LIMIT ?`

	// selectDecisions reads the agent decision trail (not governor verdicts),
	// newest first, with an optional keyset seek for pagination.
	selectDecisions = `SELECT id, ts, actor, action, target_type, target_id, details
		FROM audit_events WHERE action = 'decision'`

	// selectDecisionByID fetches a single decision audit event by its ID.
	selectDecisionByID = `SELECT id, ts, actor, action, target_type, target_id, details
		FROM audit_events WHERE action = 'decision' AND id = ? LIMIT 1`

	// selectDecisionGroups groups the whole decision trail in ONE scan by
	// everything the summary reports — outcome, safety, action class,
	// confidence band, escalation reason and what the row says about its
	// outcome history — and DecisionsSummary.AddGroup derives the totals and
	// the tallies from the groups in Go. Cardinality is tiny (~5 outcomes x 2
	// x ~6 classes x ~4 bands x ~3 reasons x 4). audit_events is append-only
	// MergeTree (no versions), so plain aggregates are exact — no argMax
	// needed. Details is the JSON written by auditFor.
	//
	// The details JSON is parsed ONCE per row, into a named tuple: a
	// JSONExtractString per field re-parses the document for every field, and
	// on the decision trail that parse is the whole cost of the read. A
	// missing or unreadable field reads '' as JSONExtractString's does. A row
	// whose sample_count is absent or null does not say what its band rested
	// on (samples_known 0, an unknown reason), as ParseDecisionDetails reads it.
	selectDecisionGroups = `SELECT
			d.outcome                                AS outcome,
			toUInt8(d.safety_band = 'safe')          AS safe,
			d.action_class                           AS action_class,
			d.confidence_band                        AS confidence_band,
			d.escalation_reason                      AS escalation_reason,
			toUInt8(isNotNull(d.sample_count))       AS samples_known,
			toUInt8(ifNull(d.sample_count, 0) > 0)   AS any_samples,
			count()                                  AS n
		FROM (
			SELECT JSONExtract(details, 'Tuple(outcome String, safety_band String, action_class String,
				confidence_band String, escalation_reason String, sample_count Nullable(Int64))') AS d
			FROM audit_events WHERE action = 'decision'
		)
		GROUP BY outcome, safe, action_class, confidence_band, escalation_reason, samples_known, any_samples`

	// selectEscalationHotspots finds findings escalated three or more times
	// within the hotspot window, each time on a new footing. It walks every
	// decision of a finding in time order, whatever its outcome, and counts
	// each escalation whose footing differs from the decision before it (the
	// first decision counts when it is one). A footing is the outcome, the
	// evidence a decision rests on (auditFor's "evidence",
	// reasoncache.EvidenceFingerprint) and the conclusion (action class,
	// confidence and safety bands, and the CoVe guardrails with their numbers
	// stripped, as concernDigest compares them).
	//
	// Consecutive rows that repeat a footing count once: Decide logs a
	// re-reason only on new evidence or a new conclusion, but the trail still
	// holds the rows logged before it did, one per sweep, and those must not
	// make a finding read as one that keeps changing. A finding that flaps
	// counts every change, through a parked decision too (escalated, parked,
	// escalated is two escalations on new footings), where counting distinct
	// footings would hide it. The evidence leaves the reasoning LogicVersion
	// out, so a bump is no change. A row written before "evidence" existed
	// reads '' there and is told apart by its outcome and conclusion.
	//
	// Memory is bounded to the findings that escalated in the window: only
	// their decisions are read and ordered. The window keeps the panel a live
	// signal: a finding that stopped coming back drops off it. The REST
	// summary and MCP read it through the same EscalationHotspots.
	selectEscalationHotspots = `SELECT target_id, countIf(outcome = 'escalated' AND (rn = 1 OR footing != prev)) AS n, max(ts) AS latest
		FROM (
			SELECT target_id, ts, outcome, footing,
				lagInFrame(footing, 1) OVER w AS prev,
				row_number() OVER w AS rn
			FROM (
				SELECT target_id, ts, id, d.outcome AS outcome,
					cityHash64(d.outcome, d.evidence, d.action_class, d.confidence_band, d.safety_band,
						arraySort(arrayMap(c -> replaceRegexpAll(c, '[0-9]+([.][0-9]+)?', ''), d.cove_concerns))) AS footing
				FROM (
					SELECT target_id, ts, id, JSONExtract(details, 'Tuple(outcome String, evidence String, action_class String,
						confidence_band String, safety_band String, cove_concerns Array(String))') AS d
					FROM audit_events
					WHERE action = 'decision'
					  AND ts >= now() - toIntervalDay(?)
					  AND target_id IN (
						SELECT DISTINCT target_id FROM audit_events
						WHERE action = 'decision'
						  AND target_id != ''
						  AND ts >= now() - toIntervalDay(?)
						  AND JSONExtractString(details, 'outcome') = 'escalated'
					  )
				)
			)
			WINDOW w AS (PARTITION BY target_id ORDER BY ts, id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)
		)
		GROUP BY target_id
		HAVING n >= 3
		ORDER BY n DESC
		LIMIT ?`

	// selectDecisionUniqueResources counts distinct resources behind the
	// decision trail's finding targets. resource_id is baked into the
	// deterministic finding id, so it is immutable across row versions and a
	// plain (non-deduped) read is version-safe under uniqExact.
	selectDecisionUniqueResources = `SELECT uniqExact(resource_id)
		FROM findings
		WHERE ` + finding.NotAlertOnlyCond + ` AND id IN (
			SELECT DISTINCT target_id FROM audit_events
			WHERE action = 'decision' AND target_type = 'finding' AND target_id != ''
		)`
)

const (
	defaultAuditLimit = 100
	// DecisionsPageLimit is the largest decision-trail page, and the default.
	DecisionsPageLimit = 100
	// hotspotLimit caps the repeatedly-escalated findings the summary surfaces —
	// a "these keep coming back" panel, not a list to page through.
	hotspotLimit = 5
	// hotspotWindowDays is how far back the hotspot panel counts escalations.
	hotspotWindowDays = 30
)

// CHRepo writes and reads the audit trail in ClickHouse.
type CHRepo struct {
	ch *db.CH
}

func NewCHRepo(ch *db.CH) *CHRepo { return &CHRepo{ch: ch} }

func (r *CHRepo) Record(ctx context.Context, e AuditEvent) error {
	if e.ID == "" {
		// Stable per (target, action, ts) for cross-referencing. The audit table
		// is append-only MergeTree, so this is a correlation id, not a dedup key.
		e.ID = dbutil.DeterministicID(e.TargetID, e.Action, e.TS.Format(time.RFC3339Nano))
	}
	err := r.ch.Batch(ctx, insertAudit, func(b driver.Batch) error {
		return b.Append(e.ID, e.TS, e.Actor, e.Action, e.TargetType, e.TargetID, e.Details)
	})
	if err != nil {
		return fmt.Errorf("Record: %w", err)
	}
	return nil
}

// ListDecisions returns the agent decision trail newest-first, one keyset page.
// A non-empty cursorTS/cursorID seeks past a prior page ((ts,id) < (cursor)).
// filter's predicates (if any) are ANDed in ahead of the cursor seek, using
// the JSONExtractString(details, ...) idiom,
// so a filtered page's keyset pagination continues correctly — page 2 seeks
// past page 1 within the same filtered set, never the unfiltered one.
func (r *CHRepo) ListDecisions(ctx context.Context, cursorTS time.Time, cursorID string, limit int, filter DecisionFilter) ([]AuditEvent, error) {
	if limit <= 0 || limit > DecisionsPageLimit {
		limit = DecisionsPageLimit
	}
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	query := selectDecisions
	args := []any{}

	switch filter.Outcome {
	case "":
		// no outcome predicate
	case OutcomeNeedsAction:
		query += " AND JSONExtractString(details, 'outcome') IN ('escalated', 'parked_for_approval')"
	case OutcomeSafeToFix:
		// Exact match to DecisionsSummary.AddGroup's quick-win rule, including
		// the suppressed_by_verdict exclusion (a denied pattern can carry
		// safety='safe' forwarded rather than recomputed, and a human already
		// refused it, so it is not a quick win). Keeping this identical to the
		// summary's predicate is what makes the banner's "N safe to fix" count
		// and the list this filter shows agree.
		query += " AND JSONExtractString(details, 'safety_band') = 'safe'" +
			" AND JSONExtractString(details, 'action_class') != 'observe'" +
			" AND JSONExtractString(details, 'outcome') != 'suppressed_by_verdict'"
	default:
		query += " AND JSONExtractString(details, 'outcome') = ?"
		args = append(args, filter.Outcome)
	}

	if filter.ActionClass != "" {
		query += " AND JSONExtractString(details, 'action_class') = ?"
		args = append(args, filter.ActionClass)
	}
	if filter.TargetID != "" {
		query += " AND target_id = ?"
		args = append(args, filter.TargetID)
	}

	if !cursorTS.IsZero() {
		query += " AND (ts, id) < (?, ?)"
		args = append(args, cursorTS, cursorID)
	}
	query += " ORDER BY ts DESC, id DESC LIMIT ?"
	args = append(args, limit)

	var out []AuditEvent
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var e AuditEvent
			if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.TargetType, &e.TargetID, &e.Details); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out = append(out, e)
		}
		return nil
	}, query, args...)
	if err != nil {
		return nil, fmt.Errorf("ListDecisions: %w", err)
	}
	return out, nil
}

// summaryTimeout bounds each leg of the decision summary.
const summaryTimeout = 10 * time.Second

// DecisionsSummary aggregates the whole decision trail: the grouped scan and
// the distinct-resource count, run concurrently (they are independent). Any
// failed leg fails the call: a partial summary rendered as a complete one is
// a degraded-input bug class. Hotspots are read apart (EscalationHotspots),
// concurrently with this call (Handler.DecisionsSummaryReport).
func (r *CHRepo) DecisionsSummary(ctx context.Context) (DecisionsSummary, error) {
	s := DecisionsSummary{ActionClasses: map[string]int{}, ConfidenceBands: map[string]int{},
		EscalationReasons: map[string]int{}, ConfidenceReasons: map[string]int{}}
	var resources int
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() (err error) {
		defer recoverLeg(gctx, "groups", &err)
		return r.decisionGroups(gctx, &s, selectDecisionGroups)
	})
	g.Go(func() (err error) {
		defer recoverLeg(gctx, "resources", &err)
		resources, err = r.decisionUniqueResources(gctx)
		return err
	})
	if err := g.Wait(); err != nil {
		return DecisionsSummary{}, fmt.Errorf("DecisionsSummary: %w", err)
	}
	s.UniqueResources = resources
	return s, nil
}

// recoverLeg turns a panicking summary leg into its error, logged, so one
// leg cannot crash the serve pod.
func recoverLeg(ctx context.Context, leg string, err *error) {
	if p := recover(); p != nil {
		log.FromContext(ctx).Error().Any("panic", p).Str("leg", leg).Msg("respond: decision summary leg panicked")
		*err = fmt.Errorf("%s: panic: %v", leg, p)
	}
}

// decisionGroups tallies the groups query (selectDecisionGroups) reads into s.
func (r *CHRepo) decisionGroups(ctx context.Context, s *DecisionsSummary, query string, args ...any) error {
	qCtx, cancel := context.WithTimeout(ctx, summaryTimeout)
	defer cancel()
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var g DecisionGroup
			var safe, samplesKnown, anySamples uint8
			var n uint64
			if err := rows.Scan(&g.Outcome, &safe, &g.ActionClass, &g.ConfidenceBand, &g.EscalationReason,
				&samplesKnown, &anySamples, &n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			g.Safe, g.SamplesKnown, g.AnySamples, g.N = safe != 0, samplesKnown != 0, anySamples != 0, int(n)
			s.AddGroup(g)
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return fmt.Errorf("groups: %w", err)
	}
	return nil
}

// decisionUniqueResources counts the distinct resources behind the trail.
func (r *CHRepo) decisionUniqueResources(ctx context.Context) (int, error) {
	qCtx, cancel := context.WithTimeout(ctx, summaryTimeout)
	defer cancel()
	var n uint64
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
		}
		return rows.Err()
	}, selectDecisionUniqueResources)
	if err != nil {
		return 0, fmt.Errorf("resources: %w", err)
	}
	return int(n), nil
}

// EscalationHotspots reads the findings escalated at least three times in
// the last hotspotWindowDays from the audit trail, at most hotspotLimit of
// them, most escalated first.
func (r *CHRepo) EscalationHotspots(ctx context.Context) ([]EscalationHotspot, error) {
	qCtx, cancel := context.WithTimeout(ctx, summaryTimeout)
	defer cancel()
	var out []EscalationHotspot
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var h EscalationHotspot
			var n uint64
			if err := rows.Scan(&h.TargetID, &n, &h.Latest); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			h.Count = int(n)
			out = append(out, h)
		}
		return rows.Err()
	}, selectEscalationHotspots, hotspotWindowDays, hotspotWindowDays, hotspotLimit)
	if err != nil {
		return nil, fmt.Errorf("EscalationHotspots: %w", err)
	}
	return out, nil
}

// GetDecision fetches a single decision audit event by ID.
func (r *CHRepo) GetDecision(ctx context.Context, id string) (AuditEvent, error) {
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var out []AuditEvent
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var e AuditEvent
			if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.TargetType, &e.TargetID, &e.Details); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out = append(out, e)
		}
		return nil
	}, selectDecisionByID, id)
	if err != nil {
		return AuditEvent{}, fmt.Errorf("GetDecision: %w", err)
	}
	if len(out) == 0 {
		return AuditEvent{}, ErrNotFound
	}
	return out[0], nil
}

// List returns recent audit events, newest first.
func (r *CHRepo) List(ctx context.Context, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > defaultAuditLimit {
		limit = defaultAuditLimit
	}
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var out []AuditEvent
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var e AuditEvent
			if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.TargetType, &e.TargetID, &e.Details); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out = append(out, e)
		}
		return nil
	}, selectAudit, limit)
	if err != nil {
		return nil, fmt.Errorf("List: %w", err)
	}
	return out, nil
}
