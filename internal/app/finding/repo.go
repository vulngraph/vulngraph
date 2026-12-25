package finding

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/db"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// batchReadTimeout bounds List/ByIDs/ByResourceIDs — sweep/batch reads that can
// legitimately scan hundreds of thousands of rows (a high-volume check_id like
// k8s-container-runs-as-root), unlike the per-finding hot-path queries (Get,
// CountByCheckID), which must fail fast under load rather than wait longer.
//
// Sized generously enough to absorb legitimate ClickHouse contention from
// other heavy queries sharing the same instance (e.g. correlate's
// LoadViewForTypes), not just this package's own query cost. Every background
// job caller (enrich_sweep, KEV, correlate, OSV, dangling, sync's lifecycle
// reconcile) has its own job Timeout well above this constant, so it is a
// small fraction of any of their budgets.
//
// The one caller class this does NOT comfortably fit is the HTTP request path
// (finding/handler.go's List, respond's ByIDs, mcp/chat/govern/scan's List):
// httpsrv's WriteTimeout is the same order of magnitude as this constant, so a
// slow query here could otherwise blow the wire-level write deadline mid
// response. httpsrv's withDeadline middleware (server.go) closes this by
// capping every request's context at a value comfortably under WriteTimeout,
// so a handler calling into finding.List/ByIDs/ByResourceIDs always gets a
// clean cancellation and a proper RFC 9457 timeout response instead.
const batchReadTimeout = 60 * time.Second

// BatchReadTimeout exports batchReadTimeout for callers (dangling.go's own
// worst-case-arithmetic test) that need to pin their own timing budget against
// its actual value instead of duplicating the number and risking silent drift.
const BatchReadTimeout = batchReadTimeout

const (
	// insertFindings deliberately carries NONE of the ten enrich:"output"
	// columns (score, score_band, enriched_at, known_exploited, dependents,
	// unused, safety_class, fix_target, must_fix_class, must_fix_reason) —
	// finding_enrichment (RecordEnrichment/UpsertEnrichment, repo_enrichment.go)
	// is their only writer, and those columns do not exist on `findings` at
	// all. TestInsertFindingsOmitsEnrichmentColumns (repo_test.go) pins this
	// column list so a future edit can't reintroduce one of the ten by habit
	// (e.g. "just also insert the score while I'm here") — it would fail at
	// the ClickHouse driver instead of silently resurrecting a stale value.
	insertFindings = `INSERT INTO findings
		(id, source, type, severity, title, description, resource_type, resource_id,
		 resource_name, region, check_id, template_id, tags, remediation, detected_at, first_detected_at, synced_at,
		 last_observed_at, resolved_at, resolution_reason)`

	// firstDetectedAtAgg reads the finding's first observation as the MINIMUM
	// non-zero first_detected_at across the id's surviving row versions —
	// deliberately not argMax like every other column here.
	//
	// argMax answers "what does the newest row say", which is exactly the
	// property that made detected_at wrong: a producer re-emitting a
	// months-old finding stamps `now` and the newest row wins. min cannot be
	// moved forward by any writer, so the value is immutable under
	// re-observation at the READ level as well as the write level
	// (Service.RecordObserved pins it) — two independent mechanisms, because
	// the write-side pin is a best-effort lookup that skips on a read error.
	//
	// The nonzero filter matters: a row written by a producer that never
	// learned about this column carries 0,
	// and a plain min() would then report 1970 for every finding it touched —
	// an infinitely old finding, demoted forever. Zero is "unknown"; unknown
	// contributes nothing (absence of evidence never demotes). If
	// EVERY version is zero the result is zero, which the age source reads as
	// unknown and skips.
	//
	// This mirrors assetArgMaxSelect's min(discovered_at)/max(last_seen)
	// (internal/app/asset/repo.go): a monotonic fact about a row's whole
	// history, not the newest row's opinion.
	firstDetectedAtAgg = `minIf(first_detected_at, first_detected_at > toDateTime(0))`

	// selectFindingsArgMax and selectFindingByID (the shared argMax read form
	// and its point-lookup twin, both joining finding_enrichment) live in
	// repo_read.go, alongside the ByIDs/ByResourceIDs/Get methods that use them.

)

// Ordinary pages filter and order only finding columns. Their enrichment is
// hydrated by ByIDs after selecting the page, so no corpus-wide join is needed.
const selectFindingBaseKeys = `SELECT f.id,
 argMax(f.severity, f.synced_at) AS severity,
 argMax(f.detected_at, f.synced_at) AS detected_at,
 minIf(f.first_detected_at, f.first_detected_at > toDateTime(0)) AS first_detected_at,
 argMax(f.resolved_at, f.synced_at) AS resolved_at
 FROM findings f`

// findingKeysEnrichmentCols is selectCollapsedFindingKeys' fe subquery column
// list — see that const's comment for why it's narrower than
// findingEnrichmentJoinCols. enr_at, never enriched_at: the same
// ILLEGAL_AGGREGATION aliasing hazard as every other fe subquery
// (sibling argMax(col, enriched_at) aggregates bare-reference
// enriched_at as their version argument).
const findingKeysEnrichmentCols = `
			argMax(score, enriched_at)          AS score,
			argMax(safety_class, enriched_at)   AS safety_class,
			argMax(must_fix_class, enriched_at) AS must_fix_class,
			max(enriched_at)                     AS enr_at`

// listWideColumns are the columns List must NOT aggregate while selecting a
// page. They are the long String columns whose argMax state dominated the old
// single-query form's memory; ByIDs fetches them
// afterwards for the ≤200 ids that survived, where the pre-aggregation
// `id IN (...)` prunes on the primary key and the idx_id bloom index.
var listWideColumns = []string{"title", "description", "remediation", "tags", "must_fix_reason", "resource_name"}

// DefaultLimit caps a findings page; the handler treats a full page (len ==
// DefaultLimit) as "there may be more" and emits a next cursor.
const DefaultLimit = 200

// effectiveLimit is the page size a request actually gets: no limit, or one
// above the cap, means DefaultLimit. Page selection, the ranked shortcut and
// the handler's "full page" test must all agree on it.
func effectiveLimit(requested int) int {
	if requested <= 0 || requested > DefaultLimit {
		return DefaultLimit
	}
	return requested
}

// CHRepo implements Repo on ClickHouse.
type CHRepo struct {
	ch  *db.CH
	now func() time.Time // synced_at source; injectable for deterministic tests
}

// Option configures a CHRepo.
type Option func(*CHRepo)

// WithClock overrides the precise ReplacingMergeTree version timestamp.
// Tests can model rapid successive writes without wall-clock sleeps.
func WithClock(now func() time.Time) Option { return func(r *CHRepo) { r.now = now } }

func NewCHRepo(ch *db.CH, opts ...Option) *CHRepo {
	r := &CHRepo{ch: ch, now: time.Now}
	for _, o := range opts {
		o(r)
	}
	return r
}

// findingBatchSize bounds enrichment writes; inventory findings use byte-aware batches.
const findingBatchSize = 500

// findingWriteBudget is the wall-clock an Upsert is guaranteed even when the
// caller's own deadline is already spent (see db.WithWriteBudget) — mirrors
// asset.assetWriteBudget for the same reason: RecordObserved runs at the end
// of a sync job's own budget, so a slow write must not inherit an
// already-exhausted parent deadline and fail before it can even start.
const findingWriteBudget = 5 * time.Minute

// Upsert writes findings. The full PRODUCER row is always written (every
// column insertFindings names), so re-records from a connector/scanner never
// produce a partial row that argMax would merge with a stale title/severity.
//
// The ten enrich:"output" fields on the Finding structs
// passed in here are NOT written — insertFindings' column list omits them,
// so whatever Score/ScoreBand/MustFixClass/etc. a caller's Finding carries is
// silently ignored for this call (`findings` has no enrichment columns at
// all). This is deliberate and
// safe: finding_enrichment (RecordEnrichment/UpsertEnrichment) is the only
// place those ten fields are persisted or read back from (every finding
// reader — Get/ByIDs/ByResourceIDs/List/Summary/Clusters/the risk rollups —
// joins it), so a caller does not need to populate, zero, or carry forward
// any of them before calling Record/RecordObserved/Resolve. enrich
// (internal/app/enrich/service.go) and KEV (internal/jobs/kev.go) write the
// ten through RecordEnrichment only and never call Record.
func (r *CHRepo) Upsert(ctx context.Context, findings []Finding) error {
	if len(findings) == 0 {
		return nil
	}
	ctx, cancel := db.WithWriteBudget(ctx, findingWriteBudget)
	defer cancel()
	findings = lastPerIdentity(ctx, findings)
	now := r.now()
	for start := 0; start < len(findings); {
		end := dbutil.CHWriteBatchEnd(findings, start, findingWriteBytes)
		chunk := findings[start:end]
		err := r.ch.Batch(ctx, insertFindings, func(b driver.Batch) error {
			for _, f := range chunk {
				if err := b.Append(
					f.ID, f.Source, f.Type, string(f.Severity), f.Title, f.Description,
					f.ResourceType, f.ResourceID, f.ResourceName, f.Region, f.CheckID,
					"", metaOrEmpty(f.Metadata), f.Remediation, f.DetectedAt,
					firstDetectedAt(f), now,
					f.LastObservedAt, f.ResolvedAt, string(f.ResolutionReason),
				); err != nil {
					return fmt.Errorf("append finding %s: %w", f.ID, err)
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("Upsert: %w", err)
		}
		start = end
	}
	return nil
}

// lastPerIdentity keeps the last row of each (source, id) in the call.
//
// Every row of one Upsert carries the same version. Two rows for one identity
// in the same insert block collapse to the last; split across two chunks they
// are stored as two versions with an equal synced_at, and then readers
// disagree: ByIDs returns the first written, the open-findings reads the
// second, and a merge keeps the second. Keeping the last row here gives every
// chunking the single-block answer.
func lastPerIdentity(ctx context.Context, findings []Finding) []Finding {
	type identity struct{ source, id string }
	last := make(map[identity]int, len(findings))
	for i, f := range findings {
		last[identity{f.Source, f.ID}] = i
	}
	if len(last) == len(findings) {
		return findings
	}
	kept := make([]Finding, 0, len(last))
	for i, f := range findings {
		if last[identity{f.Source, f.ID}] == i {
			kept = append(kept, f)
		}
	}
	log.FromContext(ctx).Warn().Int("rows", len(findings)).Int("dropped", len(findings)-len(kept)).
		Msg("finding: one write carried several rows for the same finding — kept the last of each")
	return kept
}

// List returns one page of findings, newest-first by default.
//
// It runs in two phases on purpose. Phase one selects only the page's ids using
// the narrow key projection, because List's filters are
// post-aggregation HAVINGs and so cannot prune before the GROUP BY; phase two
// hydrates those ≤200 ids through ByIDs, whose pre-aggregation `id IN (...)`
// prunes on the primary key and the idx_id bloom index. One query carrying all
// 27 columns through the unprunable aggregation is what blew the ClickHouse
// server memory limit.
//
// The two phases are not one snapshot. A finding whose row changes between them
// is returned with its phase-two state. Missing hydration rows can shorten a
// page; this is not a durable enumeration contract. Durable enrichment uses
// EnrichmentCandidates, retaining phase one's key and row count.
func (r *CHRepo) List(ctx context.Context, f Filter) ([]Finding, error) {
	qCtx, cancel := context.WithTimeout(ctx, batchReadTimeout)
	defer cancel()

	query, args, err := listKeysQuery(f)
	if err != nil {
		return nil, err
	}

	ids, complete, err := r.rankedListKeys(qCtx, f)
	if err != nil {
		return nil, fmt.Errorf("List: %w", err)
	}
	if !complete {
		if err := r.ch.Select(r.withListBudget(qCtx, f), func(rows driver.Rows) error {
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return fmt.Errorf("scan: %w", err)
				}
				ids = append(ids, id)
			}
			return rows.Err()
		}, query, args...); err != nil {
			return nil, fmt.Errorf("List: %w", err)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}

	hydrated, err := r.ByIDs(qCtx, ids)
	if err != nil {
		return nil, fmt.Errorf("List: hydrate: %w", err)
	}
	byID := make(map[string]Finding, len(hydrated))
	for _, fnd := range hydrated {
		byID[fnd.ID] = fnd
	}
	// ByIDs' order is unspecified; restore phase one's, which is the sort the
	// caller asked for and the cursor the next page will be built from.
	out := make([]Finding, 0, len(ids))
	for _, id := range ids {
		if fnd, ok := byID[id]; ok {
			out = append(out, fnd)
		}
	}
	return out, nil
}

// resourceInAccountsCond keeps a collapsed finding whose latest resource is a
// live inventory asset whose latest row is in one of the accounts; ph is the
// accounts' placeholder list, bound twice (resourceInAccountsArgs). Per id,
// like every assets read: an asset's rows are never deleted, so an older row
// in an account it has left must not count. The inner IN narrows the
// aggregation to ids that were ever in the accounts before argMax runs.
func resourceInAccountsCond(ph string) string {
	return "argMax(f.resource_id, f.synced_at) IN (SELECT id FROM assets WHERE " + asset.InventoryReadCond +
		" AND id IN (SELECT id FROM assets WHERE account_id IN (" + ph + "))" +
		" GROUP BY id HAVING argMax(account_id, synced_at) IN (" + ph + "))"
}

// resourceInAccountsArgs binds resourceInAccountsCond's two account lists.
func resourceInAccountsArgs(accountArgs []any) []any {
	return append(append([]any(nil), accountArgs...), accountArgs...)
}

// listKeysQuery builds List's phase-one page-selection query. It is a pure
// function so the shape it emits — narrow column set, filters split correctly
// across WHERE and HAVING — is directly testable without ClickHouse.
func listKeysQuery(f Filter) (string, []any, error) {
	return listKeyProjectionQuery(f, false)
}

// Collapse finding versions before joining enrichment. The join is one row per
// ID, so its strings and timestamps need not enlarge every finding aggregation
// key. Base predicates stay inside that collapse; mutable predicates follow it.
const selectCollapsedFindingKeys = `SELECT f.id, f.severity AS severity,
 fe.score AS score,fe.safety_class AS safety_class,fe.must_fix_class AS must_fix_class,
 fe.enr_at AS enriched_at,f.detected_at AS detected_at,f.first_detected_at AS first_detected_at,f.resolved_at AS resolved_at
 FROM (%s) f %s JOIN (
 SELECT id,` + findingKeysEnrichmentCols + ` FROM finding_enrichment WHERE %s GROUP BY id%s
 ) fe ON fe.id=f.id`

func listKeyProjectionQuery(f Filter, enrichmentKey bool) (string, []any, error) {
	// A provider can move or reclassify the same ID. These predicates discover
	// candidate IDs from physical rows; the latest version must still match.
	var matchConds []string
	var matchArgs []any
	if f.ResourceID != "" {
		matchConds = append(matchConds, "f.resource_id = ?")
		matchArgs = append(matchArgs, f.ResourceID)
	}
	if f.CheckID != "" {
		matchConds = append(matchConds, "f.check_id = ?")
		matchArgs = append(matchArgs, f.CheckID)
	}
	if len(f.CVEIn) > 0 {
		upper := make([]string, len(f.CVEIn))
		for i, id := range f.CVEIn {
			upper[i] = strings.ToUpper(id)
		}
		checkPh, checkArgs := dbutil.CHIn(upper)
		tagPh, tagArgs := dbutil.CHIn(upper)
		matchConds = append(matchConds,
			"(upper(f.check_id) IN ("+checkPh+") OR upper(f.tags['cve']) IN ("+tagPh+"))")
		matchArgs = append(matchArgs, append(checkArgs, tagArgs...)...)
	}
	idConds, idArgs := identityConds(f, "f.check_id", "f.source", "f.resource_id")
	matchConds = append(matchConds, idConds...)
	matchArgs = append(matchArgs, idArgs...)
	if cond, args := searchCond(f, "f.title", "f.check_id", "f.resource_id"); cond != "" {
		matchConds = append(matchConds, cond)
		matchArgs = append(matchArgs, args...)
	}

	// Resource/check predicates narrow enrichment; source alone can cover most
	// IDs and would add a large IN set without useful pruning. Built
	// separately from matchConds/matchArgs above because fe's nested
	// subquery is bare (unaliased, matching ByResourceIDs' own nested
	// subquery) while the outer WHERE is f.-qualified, and because source
	// must never reach it.
	var (
		feScopeConds []string
		feScopeArgs  []any
	)
	if f.ResourceID != "" {
		feScopeConds = append(feScopeConds, "resource_id = ?")
		feScopeArgs = append(feScopeArgs, f.ResourceID)
	}
	if f.CheckID != "" {
		feScopeConds = append(feScopeConds, "check_id = ?")
		feScopeArgs = append(feScopeArgs, f.CheckID)
	}
	if len(f.CheckIDIn) > 0 {
		ph, in := dbutil.CHIn(f.CheckIDIn)
		feScopeConds = append(feScopeConds, "check_id IN ("+ph+")")
		feScopeArgs = append(feScopeArgs, in...)
	}
	feScope := "1=1"
	if len(feScopeConds) > 0 {
		feScope = "id IN (SELECT id FROM findings WHERE " + strings.Join(feScopeConds, " AND ") + ")"
	}
	feHaving, feHavingArgs := routingHaving(f)
	joinKind := "LEFT"
	if feHaving != "" {
		joinKind = "INNER" // a finding with no enrichment row has no owner/environment to match
	}

	// Post-aggregation HAVING (on the argMax aliases): every other filter field
	// is an enrichment or lifecycle column that a re-observation/re-enrich CAN
	// rewrite — severity included: a re-observation is free to carry a
	// genuinely new severity (Service.pinFirstDetectedAt does not touch
	// severity except for the narrow KEV-oscillation guard). Filtering any of these
	// pre-aggregation would match whichever stale historical version happened to
	// satisfy the predicate instead of the finding's current state.
	var (
		havingConds []string
		havingArgs  []any
	)
	if f.Severity != "" {
		havingConds = append(havingConds, "severity = ?")
		havingArgs = append(havingArgs, string(f.Severity))
	}
	if f.MinScore > 0 {
		havingConds = append(havingConds, "score >= ?")
		havingArgs = append(havingArgs, f.MinScore)
	}
	if f.SafeOnly {
		havingConds = append(havingConds, "safety_class = 'safe'")
	}
	if f.MustFixOnly {
		havingConds = append(havingConds, "must_fix_class = 'must_fix'")
	}
	if f.MustFixClass != "" {
		havingConds = append(havingConds, "must_fix_class = ?")
		havingArgs = append(havingArgs, storedMustFixClass(f.MustFixClass))
	}
	if f.Unenriched {
		// enriched_at is unset (zero DateTime) until a finding is scored. This
		// selects the never-enriched backlog the enrich sweep backfills.
		havingConds = append(havingConds, "enriched_at < toDateTime('2000-01-01 00:00:00')")
	}
	if f.StaleFirst {
		// The never-enriched backlog is Unenriched's job (score=0 sentinel); StaleFirst
		// only walks findings that HAVE been enriched at least once, oldest first.
		havingConds = append(havingConds, "enriched_at >= toDateTime('2000-01-01 00:00:00')")
	}
	if !f.EnrichedBefore.IsZero() {
		havingConds = append(havingConds, "enriched_at <= fromUnixTimestamp64Milli(toInt64(?))")
		havingArgs = append(havingArgs, f.EnrichedBefore.UnixMilli())
	}
	if !f.IncludeResolved {
		// Auto-resolved findings are hidden by default — a fixed issue
		// must not linger in lists/worklists. resolved_at is zero while open.
		havingConds = append(havingConds, "resolved_at < toDateTime('2000-01-01 00:00:00')")
	}
	if !f.DetectedAfter.IsZero() {
		// detected_at is NOT identity-stable: checks.eval stamps `now` on every
		// re-run of a changed asset, and a check-registry backfill
		// re-runs ALL assets, bumping it further — so it belongs in
		// HAVING, not the pre-aggregation WHERE above.
		havingConds = append(havingConds, "detected_at >= ?")
		havingArgs = append(havingArgs, f.DetectedAfter)
	}
	if !f.DetectedBefore.IsZero() {
		havingConds = append(havingConds, "detected_at <= ?")
		havingArgs = append(havingArgs, f.DetectedBefore)
	}

	if f.Cursor != "" {
		switch {
		case f.StaleFirst:
			c, err := decodeStaleCursor(f.Cursor)
			if err != nil {
				return "", nil, err
			}
			// Ascending seek — oldest-enriched-first, so resume strictly after the
			// last page's seek key instead of DESC's "before". enriched_at is a
			// HAVING field (see above), so the seek condition is too.
			//
			// enriched_at is DateTime64(3), but clickhouse-go binds a time.Time
			// as a seconds-precision DateTime: binding it would truncate the
			// cursor's milliseconds, so rows in the same second as the page's
			// last row (ms after it) would compare greater-or-equal and be
			// re-served. The cursor is bound as epoch milliseconds instead.
			havingConds = append(havingConds, "(enriched_at, id) > (fromUnixTimestamp64Milli(toInt64(?)), ?)")
			havingArgs = append(havingArgs, c.ts.UnixMilli(), c.id)
		case f.OldestFirst:
			c, err := decodeCursor(f.Cursor, false)
			if err != nil {
				return "", nil, err
			}
			// Ascending seek — resume strictly AFTER the last page's key, the
			// mirror of the descending default below.
			havingConds = append(havingConds, "(detected_at, id) > (?, ?)")
			havingArgs = append(havingArgs, c.ts, c.id)
		case f.NewestFirstSeen && !f.SortByScore:
			c, err := decodeFirstSeenCursor(f.Cursor)
			if err != nil {
				return "", nil, err
			}
			havingConds = append(havingConds, "(first_detected_at, id) < (?, ?)")
			havingArgs = append(havingArgs, c.ts, c.id)
		default:
			c, err := decodeCursor(f.Cursor, f.SortByScore)
			if err != nil {
				return "", nil, err
			}
			// Keyset seek against the aggregated (argMax) value — score and
			// detected_at are both HAVING fields.
			if f.SortByScore {
				havingConds = append(havingConds, "(score, id) < (?, ?)")
				havingArgs = append(havingArgs, c.score, c.id)
			} else {
				havingConds = append(havingConds, "(detected_at, id) < (?, ?)")
				havingArgs = append(havingArgs, c.ts, c.id)
			}
		}
	}

	inner := selectFindingBaseKeys
	var args []any
	var baseConds []string
	if f.Source != "" {
		baseConds = append(baseConds, "f.source = ?")
		args = append(args, f.Source)
	}
	if f.LiveOnly {
		if f.CheckID == "" {
			return "", nil, ErrLiveOnlyNeedsCheck
		}
		// source is part of the finding's identity, so it filters before the
		// collapse.
		baseConds = append(baseConds, "f.source != '"+SourceIaC+"'")
	}
	match := strings.Join(matchConds, " AND ")
	if match != "" {
		// Scope both reads to the requested source. Without a source, List
		// selects the winner across all observations of a global finding ID.
		candidateConds := append(append([]string{}, baseConds...), match)
		if f.Source != "" {
			args = append(args, f.Source)
		}
		baseConds = append(baseConds, "f.id IN (SELECT f.id FROM findings f WHERE "+strings.Join(candidateConds, " AND ")+")")
		args = append(args, matchArgs...)
	}
	if len(f.IDIn) > 0 {
		// id is the identity column, so the exact set filters before the collapse.
		ph, in := dbutil.CHIn(f.IDIn)
		baseConds = append(baseConds, "f.id IN ("+ph+")")
		args = append(args, in...)
	}
	if len(baseConds) > 0 {
		inner += " WHERE " + strings.Join(baseConds, " AND ")
	}
	inner += " GROUP BY f.id"
	predicate := " HAVING "
	if match != "" {
		// Aggregate only one boolean per candidate ID, even for the CVE map
		// tag. The original columns need no string-valued aggregate states.
		inner += " HAVING argMax(" + match + ", f.synced_at)"
		args = append(args, matchArgs...)
		predicate = " AND "
	}
	if len(f.ResourceAccountIn) > 0 {
		// On the latest observation's resource: a finding that moved to a
		// resource outside the accounts no longer matches. The asset side is
		// gated like every inventory read and takes each id's latest account,
		// so an asset that moved out of the accounts, or is no longer live,
		// does not let its findings through.
		ph, accountArgs := dbutil.CHIn(f.ResourceAccountIn)
		cond := resourceInAccountsCond(ph)
		if match != "" {
			inner += " AND " + cond
		} else {
			inner += " HAVING " + cond
		}
		args = append(args, resourceInAccountsArgs(accountArgs)...)
		predicate = " AND "
	}
	if f.LiveOnly {
		cond, condArgs := liveResourceCondFor(f.CheckID, f.ExcludedScopes)
		if match != "" || len(f.ResourceAccountIn) > 0 {
			inner += " AND " + cond
		} else {
			inner += " HAVING " + cond
		}
		args = append(args, condArgs...)
		predicate = " AND "
	}
	needsEnrichment := f.MinScore > 0 || f.SortByScore || f.SafeOnly || f.MustFixOnly || f.MustFixClass != "" ||
		f.Unenriched || f.StaleFirst || !f.EnrichedBefore.IsZero() || feHaving != ""
	if needsEnrichment {
		inner = fmt.Sprintf(selectCollapsedFindingKeys, inner, joinKind, feScope, feHaving)
		args = append(append(args, feScopeArgs...), feHavingArgs...)
		predicate = " WHERE "
	}
	if len(havingConds) > 0 {
		inner += predicate + strings.Join(havingConds, " AND ")
		args = append(args, havingArgs...)
	}

	orderCol, orderDir := "detected_at", "DESC"
	switch {
	case f.SortByScore:
		orderCol = "score"
	case f.StaleFirst:
		orderCol, orderDir = "enriched_at", "ASC"
	case f.OldestFirst:
		orderDir = "ASC"
	case f.NewestFirstSeen:
		orderCol = "first_detected_at"
	}

	args = append(args, effectiveLimit(f.Limit))

	// The ORDER BY / LIMIT sit OUTSIDE the aggregation so the sort runs over the
	// rows the latest-state filters kept. List
	// projects IDs for ByIDs hydration; durable enrichment paging also returns
	// the original seek key from this same selection snapshot.
	projection := "id"
	if enrichmentKey {
		projection += ", enriched_at"
	}
	return "SELECT " + projection + " FROM (" + inner + ") ORDER BY " + orderCol + " " + orderDir +
		", id " + orderDir + " LIMIT ?", args, nil
}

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

// boolToUint8 maps a bool to ClickHouse's UInt8 (it has no native bool).
func boolToUint8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// firstDetectedAt is the value written to the first_detected_at column. A
// caller that constructed a Finding without going through Service (a producer
// emitting a brand-new violation, a test, a future feed) leaves it zero; write
// that finding's own DetectedAt instead, never zero. Writing zero would poison
// the min-over-nonzero read for the rest of the finding's life if the nonzero
// filter were ever dropped, and would mean a genuinely-new finding has no
// recorded first observation at all until something else re-writes it.
//
// This is a floor, not the pin: pinning an EXISTING finding's value to what is
// already stored is Service.RecordObserved's job, which knows the prior row.
// The repo cannot — it does not read before it writes.
func firstDetectedAt(f Finding) time.Time {
	if f.FirstDetectedAt.IsZero() {
		return f.DetectedAt
	}
	return f.FirstDetectedAt
}

// metaOrEmpty guarantees a non-nil map for the ClickHouse Map(String,String)
// column — the driver rejects a nil map on Append.
func metaOrEmpty(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
