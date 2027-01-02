package finding

import (
	"context"
	"fmt"
	"time"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Repo is the finding storage the service needs. CHRepo implements it.
type Repo interface {
	Upsert(ctx context.Context, findings []Finding) error
	UpsertEnrichment(ctx context.Context, enrichments []Enrichment) error
	List(ctx context.Context, f Filter) ([]Finding, error)
	EnrichedSince(ctx context.Context, t time.Time) (bool, error)
	EnrichmentCandidates(ctx context.Context, f Filter) (EnrichmentPage, error)
	Summary(ctx context.Context, f Filter) (Summary, error)
	Clusters(ctx context.Context, f Filter, page ClusterPage) ([]Cluster, int, error)
	RiskByResource(ctx context.Context, ids []string) (map[string]Risk, error)
	RiskiestResources(ctx context.Context, limit int) ([]ResourceRisk, error)
	RankResources(ctx context.Context, sel RankSelect) ([]RankedResource, error)
	TopFindingByResource(ctx context.Context, ids []string) (map[string]TopFinding, error)
	SignalsByResource(ctx context.Context) (map[string]ResourceSignals, error)
	Get(ctx context.Context, id string) (Finding, error)
	ByIDs(ctx context.Context, ids []string) ([]Finding, error)
	ByResourceIDs(ctx context.Context, ids []string) ([]Finding, error)
	// OpenPrivescCounts, KnownExploited, OpenByChecks and ResolutionStates are
	// the enrich page's narrow reads: a few columns, never the wide findings rows.
	OpenPrivescCounts(ctx context.Context, resourceIDs []string) (map[string]int, error)
	KnownExploited(ctx context.Context, ids []string) (map[string]bool, error)
	OpenByChecks(ctx context.Context, source string, checkIDs, metadataKeys []string) (map[string]CheckListing, error)
	ResolutionStates(ctx context.Context, ids []string) (map[string]bool, error)
	OpenKeysByConnector(ctx context.Context, source, connectorID string) ([]OpenKey, error)
	OpenCheckIDs(ctx context.Context, source string, excl []ExcludedScope) (OpenChecks, error)
	OpenResourcesByCheck(ctx context.Context, checkIDs []string, excl []ExcludedScope) (map[string][]string, error)
	OpenResourceSets(ctx context.Context, checkIDs []string, excl []ExcludedScope) (map[string]CheckResources, error)
	OpenResourceCounts(ctx context.Context, pairs []ControlCheck, excl []ExcludedScope) (byControl, byCheck map[string]ResourceCount, err error)
	OpenGradeCounts(ctx context.Context, pairs []ControlCheck, excluded []ControlCheckResource, excl []ExcludedScope) (map[ControlCheck]GradeCounts, error)
	CountByCheckID(ctx context.Context, source, checkID string) (int, error)
	CountsByCheckIDs(ctx context.Context, source string, checkIDs []string) (map[string]int, error)
	OpenCountsByResource(ctx context.Context, resourceID string) (ResourceCounts, error)
	UnenrichedCounts(ctx context.Context) ([]SeverityCount, error)
	MustFixCoverage(ctx context.Context) ([]ClassificationCoverage, error)
	AgeIntegrity(ctx context.Context) (AgeIntegrity, error)
	CheckQuality(ctx context.Context) ([]CheckQuality, int, error)
	OpenKEVIDsBehindCutoff(ctx context.Context, cutoff time.Time, afterID string, limit int) ([]string, error)
	OpenScopedIDsBehindCutoff(ctx context.Context, cutoff time.Time, sources, checkIDs []string, afterID string, limit int) ([]string, error)
	SourceActivity(ctx context.Context) ([]SourceActivity, error)
}

type Service struct {
	repo         Repo
	resolved     ResolveObserver
	resolvedRows func(context.Context, []Finding)
	audit        AuditRecorder        // nil: no audit rows (tests)
	agent        func(Finding) string // AgentRefusal; nil refuses every API-key resolve
	// summaries shares one overview scan per source between requests.
	summaries summarySnapshots
	// excluded lists the regions admins excluded from collection; nil reads
	// none (WithExcludedScopes).
	excluded ExcludedScopes
	ownerCfg OwnerConfigSource // nil: owners are matched and counted as stored
	stale    StaleLogicCounter // nil: the stale-logic count is not read
	// sourceGroups resolves package findings' source groups; nil: never grouped.
	sourceGroups SourceGrouper
}

// ExcludedScopes lists the regions admins excluded from their connectors'
// collection. cmd/graph adapts connector.Service to it.
type ExcludedScopes interface {
	ExcludedScopes(ctx context.Context) ([]ExcludedScope, error)
}

// ExcludedScopesFunc adapts a closure to ExcludedScopes.
type ExcludedScopesFunc func(ctx context.Context) ([]ExcludedScope, error)

func (f ExcludedScopesFunc) ExcludedScopes(ctx context.Context) ([]ExcludedScope, error) {
	return f(ctx)
}

// WithExcludedScopes drops admin-excluded regions' findings from the
// compliance reads. Call once at construction.
func (s *Service) WithExcludedScopes(e ExcludedScopes) *Service { s.excluded = e; return s }

// excludedScopes reads the excluded regions before any compliance read.
func (s *Service) excludedScopes(ctx context.Context) ([]ExcludedScope, error) {
	if s.excluded == nil {
		return nil, nil
	}
	excl, err := s.excluded.ExcludedScopes(ctx)
	if err != nil {
		return nil, fmt.Errorf("excluded regions unreadable: %w", err)
	}
	return excl, nil
}

// StaleLogicCounter counts the findings whose stored verdict was computed
// under an older enrichment logic version. enrichcache.Service implements it.
type StaleLogicCounter interface {
	StaleLogic(ctx context.Context) (int, error)
}

// WithStaleLogic wires the stale-logic count into Summary.
func (s *Service) WithStaleLogic(c StaleLogicCounter) *Service { s.stale = c; return s }

func NewService(repo Repo) *Service { return &Service{repo: repo} }

// ResolveObserver is told which findings a Resolve closed, after the write.
// enrichcache.Service implements it: it ends each finding's alert episode, so a
// regression of the same id alerts again.
type ResolveObserver interface {
	FindingsResolved(ctx context.Context, findingIDs []string) error
}

// WithResolveObserver wires o into every Resolve. Call once at construction.
func (s *Service) WithResolveObserver(o ResolveObserver) *Service { s.resolved = o; return s }

// WithResolvedRows runs an additional best-effort observer on the current rows
// after resolution is persisted. Install it once, before serving work.
func (s *Service) WithResolvedRows(observer func(context.Context, []Finding)) *Service {
	s.resolvedRows = observer
	return s
}

// Record stores a batch of findings exactly as given, with no lifecycle
// stamping. It has no production caller and must not gain one from a
// score-writer: the row it writes carries the caller's copy of resolved_at/
// last_observed_at/severity, so a write built from an earlier read reopens a
// finding resolved since (or re-resolves one reopened since). Enrich and the
// KEV refresh write RecordEnrichment only; producers use RecordObserved.
//
// Upsert's column list does not include the ten enrich:"output" fields, so
// this call never touches them.
func (s *Service) Record(ctx context.Context, findings []Finding) error {
	if err := s.repo.Upsert(ctx, findings); err != nil {
		return fmt.Errorf("Record: %w", err)
	}
	return nil
}

// RecordEnrichment writes enrichment outputs to finding_enrichment.
// This is the ONLY writer of the ten enrich:"output" fields:
// no producer or lifecycle write can reach them (insertFindings, repo.go,
// carries none of the ten columns), and Record/Upsert on `findings` cannot
// touch them either. A producer re-observation therefore PHYSICALLY CANNOT
// clobber enrichment: there is no shared row left to lose an update on.
func (s *Service) RecordEnrichment(ctx context.Context, enrichments []Enrichment) error {
	if err := s.repo.UpsertEnrichment(ctx, enrichments); err != nil {
		return fmt.Errorf("RecordEnrichment: %w", err)
	}
	return nil
}

// RecordObserved stores freshly-observed findings: a check just fired or a
// provider/scanner just reported them. Stamps LastRecordedAt and clears any
// prior resolution — a re-observed resolved finding is a regression, reopened
// automatically because the new full row supersedes the old ReplacingMergeTree
// version. Observation producers (sync, scanners, feeds) call this;
// enrichment writers use RecordEnrichment.
//
// Also pins FirstDetectedAt forward
// from the finding's stored version, BEFORE writing — see
// pinFirstDetectedAt's doc. This runs unconditionally for every
// RecordObserved caller: every caller builds a fresh Finding{} that knows
// only the raw facts of this observation, not the finding's actual first-seen
// date, so without the pin a routine re-observation would reset a month-old
// finding's recorded age to "just now" (the FindingAge input).
//
// This does NOT carry forward the ten enrich:"output" fields (score,
// must_fix_class, etc.) — insertFindings (repo.go) does not write those
// columns at all, so there is nothing on the `findings` row for this Upsert
// to reset and nothing to carry. finding_enrichment (RecordEnrichment) is
// their sole store, written only by enrich/KEV, never touched by an
// observation producer.
func (s *Service) RecordObserved(ctx context.Context, findings []Finding) error {
	if err := s.pinFirstDetectedAt(ctx, findings); err != nil {
		return fmt.Errorf("RecordObserved: %w", err)
	}
	if err := s.writeObserved(ctx, findings); err != nil {
		return fmt.Errorf("RecordObserved: %w", err)
	}
	return nil
}

// writeObserved stamps the observation and writes the full producer rows.
// Callers have already pinned FirstDetectedAt.
func (s *Service) writeObserved(ctx context.Context, findings []Finding) error {
	now := time.Now()
	for i := range findings {
		findings[i].LastRecordedAt = now
		findings[i].ResolvedAt = time.Time{}
	}
	return s.repo.Upsert(ctx, findings)
}

// pinFirstDetectedAt prevents a producer re-confirming an EXISTING finding
// (identical deterministic ID) from resetting its recorded first observation.
// A producer builds a fresh Finding{} per violation with FirstDetectedAt at
// its Go zero value — RecordObserved's Upsert would otherwise make that
// zero-age version the latest ReplacingMergeTree row and a month-old finding
// would read as brand new. Fetches the stored versions of found's IDs and
// pins each one's FirstDetectedAt to the oldest known non-zero timestamp
// across the stored and incoming rows (see earliest's doc) — this is the
// age input and must never move forward on re-observation.
//
// Severity is not carried: it is the producer's raw input, and KEV never
// writes it (kev.Enrich only sets KnownExploited, which lives in
// finding_enrichment). A producer's severity change, up or down, is recorded
// as reported.
//
// A read failure is returned, and RecordObserved then writes nothing: writing
// without the stored versions would make a zero-age row the latest one — a
// month-old finding re-recorded as brand new. The producer's next sweep
// re-observes it.
func (s *Service) pinFirstDetectedAt(ctx context.Context, found []Finding) error {
	if len(found) == 0 {
		return nil
	}
	ids := make([]string, len(found))
	for i, f := range found {
		ids[i] = f.ID
	}
	byID, err := s.firstObservationTimes(ctx, ids)
	if err != nil {
		return fmt.Errorf("pinFirstDetectedAt: %w", err)
	}
	for i, f := range found {
		prev, ok := byID[f.ID]
		if !ok {
			continue
		}
		found[i].FirstDetectedAt = earliest(prev, f.FirstDetectedAt, f.DetectedAt)
	}
	return nil
}

// earliest returns the oldest non-zero timestamp, or the zero time if every
// candidate is zero. Zero is "unknown", not "the epoch" — a plain min would let
// one unset field pin a finding's first observation to 1970 and demote it
// forever.
func earliest(ts ...time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.IsZero() || t.Year() < 2000 {
			continue // zero, or a driver-decoded DateTime(0)
		}
		if out.IsZero() || t.Before(out) {
			out = t
		}
	}
	return out
}

// Resolve marks findings resolved for a declared reason. Rows are re-written with
// ResolvedAt and ResolutionReason set so default readers drop them while history
// stays queryable.
//
// reason is a required parameter rather than a field on Finding on purpose: the
// compiler then rejects an unexplained resolution, and there is no way to forget it
// at a new call site. That matters because "resolved" without "why" makes check
// quality unmeasurable: a check driving real remediation and a check narrating
// cloud churn would produce identical data (see resolution.go). An invalid or
// empty reason is an error, not a silent default.
func (s *Service) Resolve(ctx context.Context, findings []Finding, reason ResolutionReason) error {
	_, err := s.resolve(ctx, findings, reason)
	return err
}

func (s *Service) resolve(ctx context.Context, findings []Finding, reason ResolutionReason) (int, error) {
	if len(findings) == 0 {
		return 0, nil
	}
	if !reason.Valid() {
		return 0, fmt.Errorf("Resolve: %w: %q is not one of fixed/resource_gone/manual/provider_closed/withdrawn",
			ErrInvalidResolution, reason)
	}
	now := time.Now()
	for i := range findings {
		findings[i].ResolvedAt = now
		findings[i].ResolutionReason = reason
	}
	// The write is built from rows re-read by id, never from the caller's copy:
	// that copy may be minutes old, and writing it back as the newest
	// ReplacingMergeTree version reverts whatever a sync recorded since (a
	// re-observation's metadata, title, last_observed_at, a KEV severity).
	// Only the resolution itself — and the resolution annotations a caller adds
	// (resolved_reason/resolved_by) — come from the caller. A finding the
	// re-read no longer finds is not written: resolving it would create it.
	fresh := make([]Finding, 0, len(findings))
	for start := 0; start < len(findings); start += resourceIDBatchSize {
		chunk := findings[start:min(start+resourceIDBatchSize, len(findings))]
		ids := make([]string, len(chunk))
		byID := make(map[string]Finding, len(chunk))
		for i, f := range chunk {
			ids[i] = f.ID
			byID[f.ID] = f
		}
		stored, err := s.repo.ByIDs(dbutil.ReadOwnWrites(ctx), ids)
		if err != nil {
			return 0, fmt.Errorf("Resolve: re-read: %w", err)
		}
		for _, st := range stored {
			caller := byID[st.ID]
			// Retirement evidence belongs to the resource observed by the caller.
			if reason == ReasonResourceGone && (caller.ResourceID != st.ResourceID || st.Resolved()) {
				continue
			}
			st.ResolvedAt, st.ResolutionReason = now, reason
			for _, k := range resolutionMetaKeys {
				if v, ok := caller.Metadata[k]; ok {
					if st.Metadata == nil {
						st.Metadata = map[string]string{}
					}
					st.Metadata[k] = v
				}
			}
			fresh = append(fresh, st)
		}
	}
	if skipped := len(findings) - len(fresh); skipped > 0 {
		log.FromContext(ctx).Warn().Int("skipped", skipped).Int("requested", len(findings)).Str("reason", string(reason)).
			Msg("finding: resolve skipped missing or ineligible findings")
	}
	if len(fresh) == 0 {
		return 0, nil
	}
	if err := s.repo.Upsert(ctx, fresh); err != nil {
		return 0, fmt.Errorf("Resolve: %w", err)
	}
	if s.resolved != nil {
		ids := make([]string, len(fresh))
		for i, f := range fresh {
			ids[i] = f.ID
		}
		// Best-effort: the resolution is already written. A failure leaves the
		// alert episode open, so a regression of these ids would not re-alert —
		// logged at error so it is visible.
		if err := s.resolved.FindingsResolved(ctx, ids); err != nil {
			log.FromContext(ctx).Error().Err(err).Int("findings", len(ids)).
				Msg("finding: resolve observer failed; a regression of these findings may not re-alert")
		}
	}
	if s.resolvedRows != nil {
		s.resolvedRows(ctx, fresh)
	}
	return len(fresh), nil
}

// resolutionMetaKeys are the metadata a resolver records about the resolution
// itself (the manual-resolve handler), carried onto the re-read row.
var resolutionMetaKeys = []string{"resolved_reason", "resolved_by"}

// resourceIDBatchSize bounds the Go-side size of one ByResourceIDs result. A
// purge can span thousands of resource IDs, and a dense resource can carry
// thousands of findings on its own, so an unbatched call would materialise a
// very large []Finding at once.
const resourceIDBatchSize = 500

// ResolveGoneByResourceIDs resolves every OPEN finding on any of the given
// resource IDs with ReasonResourceGone — the counterpart to
// asset.Service.PurgeAccount: an asset that has just been purged because its
// account is confirmed gone leaves its findings behind unless something
// explicitly closes them (findings are never silently orphaned).
// Batches the lookup because a purge can span thousands of resource IDs — see
// resourceIDBatchSize.
func (s *Service) ResolveGoneByResourceIDs(ctx context.Context, ids []string) (int, error) {
	resolved := 0
	for start := 0; start < len(ids); start += resourceIDBatchSize {
		end := min(start+resourceIDBatchSize, len(ids))
		batch, err := s.repo.ByResourceIDs(ctx, ids[start:end])
		if err != nil {
			return resolved, fmt.Errorf("ResolveGoneByResourceIDs: %w", err)
		}
		open := make([]Finding, 0, len(batch))
		for _, f := range batch {
			if !f.Resolved() {
				open = append(open, f)
			}
		}
		if len(open) == 0 {
			continue
		}
		n, err := s.resolve(ctx, open, ReasonResourceGone)
		if err != nil {
			return resolved, fmt.Errorf("ResolveGoneByResourceIDs: %w", err)
		}
		resolved += n
	}
	return resolved, nil
}

// List returns findings matching the filter, newest first.
func (s *Service) List(ctx context.Context, f Filter) ([]Finding, error) {
	// A live-only read lists what compliance counts, so it drops the
	// admin-excluded regions the compliance reads drop.
	if f.LiveOnly && f.ExcludedScopes == nil {
		var err error
		f.ExcludedScopes, err = s.excludedScopes(ctx)
		if err != nil {
			return nil, fmt.Errorf("List: %w", err)
		}
	}
	f, err := s.withOwnerMatch(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("List: %w", err)
	}
	out, err := s.repo.List(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("List: %w", err)
	}
	return out, nil
}

// scoreOrderMargin widens ScoreOrderMoved's probe back from the walk start.
// enriched_at is stamped on the worker's clock when a finding is prepared, and
// the row lands later, up to an enrich job's 5-minute timeout: a re-score
// written after the walk began can carry a stamp before it, and the serving
// clock may differ from the worker's (asset.exposureClockSkew allows 2
// minutes). The margin covers both.
const scoreOrderMargin = 10 * time.Minute

// ScoreOrderMoved reports whether a score-sorted page read from a cursor may
// have skipped or repeated rows. Scores are rewritten in place, so a finding
// re-scored after the walk began can rise past the cursor (never served) or
// fall behind it (served twice). The check is coarse: any re-score since the
// walk began counts, and a walk whose start is unknown always counts.
func (s *Service) ScoreOrderMoved(ctx context.Context, f Filter) (bool, error) {
	if !f.SortByScore || f.Cursor == "" {
		return false, nil
	}
	if f.WalkStart.IsZero() {
		return true, nil
	}
	moved, err := s.repo.EnrichedSince(ctx, f.WalkStart.Add(-scoreOrderMargin))
	if err != nil {
		return false, fmt.Errorf("ScoreOrderMoved: %w", err)
	}
	return moved, nil
}

// Get returns one finding by ID, or ErrNotFound.
func (s *Service) Get(ctx context.Context, id string) (Finding, error) {
	f, err := s.repo.Get(ctx, id)
	if err != nil {
		return Finding{}, fmt.Errorf("Get: %w", err)
	}
	return f, nil
}

// ByResourceIDs returns findings for the given resource IDs. Used by the
// post-correlate invalidation path and the lifecycle reconcilers. Propagates
// ErrResultTooLarge, which callers must treat as a skipped read, not an empty one.
func (s *Service) ByResourceIDs(ctx context.Context, ids []string) ([]Finding, error) {
	out, err := s.repo.ByResourceIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ByResourceIDs: %w", err)
	}
	return out, nil
}

// ByIDs returns the current rows for the given finding ids (order unspecified).
func (s *Service) ByIDs(ctx context.Context, ids []string) ([]Finding, error) {
	out, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ByIDs: %w", err)
	}
	return out, nil
}

// QueueSummaryByIDs reads only the fields used by the governor summary.
func (s *Service) QueueSummaryByIDs(ctx context.Context, ids []string) ([]Finding, error) {
	if narrow, ok := s.repo.(interface {
		QueueSummaryByIDs(context.Context, []string) ([]Finding, error)
	}); ok {
		out, err := narrow.QueueSummaryByIDs(ctx, ids)
		if err != nil {
			return nil, fmt.Errorf("QueueSummaryByIDs: %w", err)
		}
		return out, nil
	}
	return s.ByIDs(ctx, ids)
}

// OpenKeysByConnector returns the open findings of source last emitted by
// connectorID. Propagates ErrResultTooLarge, which callers must treat as a
// skipped read, not an empty one.
func (s *Service) OpenKeysByConnector(ctx context.Context, source, connectorID string) ([]OpenKey, error) {
	out, err := s.repo.OpenKeysByConnector(ctx, source, connectorID)
	if err != nil {
		return nil, fmt.Errorf("OpenKeysByConnector: %w", err)
	}
	return out, nil
}

// OpenCheckIDs returns the check_ids that have at least one current finding,
// split into live and declared (SourceIaC) evidence, optionally scoped by
// source. Used by compliance without pagination.
func (s *Service) OpenCheckIDs(ctx context.Context, source string) (OpenChecks, error) {
	excl, err := s.excludedScopes(ctx)
	if err != nil {
		return OpenChecks{}, fmt.Errorf("OpenCheckIDs: %w", err)
	}
	ids, err := s.repo.OpenCheckIDs(ctx, source, excl)
	if err != nil {
		return OpenChecks{}, fmt.Errorf("OpenCheckIDs: %w", err)
	}
	return ids, nil
}

// OpenResourcesByCheck returns, for the given checks, the distinct resources
// with an open live finding — the same open-and-alive set OpenCheckIDs reads.
// Used by the compliance auditor export.
func (s *Service) OpenResourcesByCheck(ctx context.Context, checkIDs []string) (map[string][]string, error) {
	excl, err := s.excludedScopes(ctx)
	if err != nil {
		return nil, fmt.Errorf("OpenResourcesByCheck: %w", err)
	}
	out, err := s.repo.OpenResourcesByCheck(ctx, checkIDs, excl)
	if err != nil {
		return nil, fmt.Errorf("OpenResourcesByCheck: %w", err)
	}
	return out, nil
}

// OpenResourceCounts counts the distinct resources with an open live finding
// per control and per check of the given pairs, reading no resource ID out.
// Used by the compliance control rollup on every read.
func (s *Service) OpenResourceCounts(ctx context.Context, pairs []ControlCheck) (map[string]ResourceCount, map[string]ResourceCount, error) {
	excl, err := s.excludedScopes(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("OpenResourceCounts: %w", err)
	}
	byControl, byCheck, err := s.repo.OpenResourceCounts(ctx, pairs, excl)
	if err != nil {
		return nil, nil, fmt.Errorf("OpenResourceCounts: %w", err)
	}
	return byControl, byCheck, nil
}

// OpenGradeCounts counts, per control/check pair, the open live findings by
// graded severity and score band, leaving out the excluded resources. Used by
// the compliance control rollup so a failing check reports how its findings
// were graded, not only the check's catalog severity.
func (s *Service) OpenGradeCounts(ctx context.Context, pairs []ControlCheck, excluded []ControlCheckResource) (map[ControlCheck]GradeCounts, error) {
	excl, err := s.excludedScopes(ctx)
	if err != nil {
		return nil, fmt.Errorf("OpenGradeCounts: %w", err)
	}
	out, err := s.repo.OpenGradeCounts(ctx, pairs, excluded, excl)
	if err != nil {
		return nil, fmt.Errorf("OpenGradeCounts: %w", err)
	}
	return out, nil
}

// OpenResourceSets is OpenResourcesByCheck plus, per check, whether a live
// finding names no resource. Used by the compliance control rollup, where a
// person's per-resource exception can never cover an unnamed finding.
func (s *Service) OpenResourceSets(ctx context.Context, checkIDs []string) (map[string]CheckResources, error) {
	excl, err := s.excludedScopes(ctx)
	if err != nil {
		return nil, fmt.Errorf("OpenResourceSets: %w", err)
	}
	out, err := s.repo.OpenResourceSets(ctx, checkIDs, excl)
	if err != nil {
		return nil, fmt.Errorf("OpenResourceSets: %w", err)
	}
	return out, nil
}

// OpenCountsByResource counts a resource's open findings (total, critical,
// KEV) in one read, the set List returns for its ResourceID.
func (s *Service) OpenCountsByResource(ctx context.Context, resourceID string) (ResourceCounts, error) {
	c, err := s.repo.OpenCountsByResource(ctx, resourceID)
	if err != nil {
		return ResourceCounts{}, fmt.Errorf("OpenCountsByResource: %w", err)
	}
	return c, nil
}

// CountByCheckID returns the number of distinct resources with a finding of the
// given check_id and source. Used by the CrossCluster enrich source to score
// systemic issues without loading all findings into Go memory.
func (s *Service) CountByCheckID(ctx context.Context, source, checkID string) (int, error) {
	n, err := s.repo.CountByCheckID(ctx, source, checkID)
	if err != nil {
		return 0, fmt.Errorf("CountByCheckID: %w", err)
	}
	return n, nil
}

// CountsByCheckIDs is CountByCheckID for many check ids of one source in one
// read: an enrich page's CrossCluster counts together.
func (s *Service) CountsByCheckIDs(ctx context.Context, source string, checkIDs []string) (map[string]int, error) {
	out, err := s.repo.CountsByCheckIDs(ctx, source, checkIDs)
	if err != nil {
		return nil, fmt.Errorf("CountsByCheckIDs: %w", err)
	}
	return out, nil
}
