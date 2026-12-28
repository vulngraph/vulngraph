package findingctx

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Findings fetches a finding by id. finding.Service implements it.
type Findings interface {
	Get(ctx context.Context, id string) (finding.Finding, error)
}

// ContextBuilder assembles the connected-graph context (blast/peers/exposure/
// provenance). respond.Service implements it.
type ContextBuilder interface {
	Context(ctx context.Context, f finding.Finding) (respond.ContextPack, error)
}

// Reasoner reads the cached reasoning decision. reasoncache.Service implements it.
type Reasoner interface {
	Get(ctx context.Context, findingID string) (reasoncache.Entry, error)
}

// FactorReader reads the per-source score breakdown. enrich.Service implements it.
type FactorReader interface {
	FactorsAsOf(ctx context.Context, findingID string) ([]enrich.Factor, time.Time, error)
}

// Suppressions reads one finding's suppression standing. suppress.Service
// implements it.
type Suppressions interface {
	State(ctx context.Context, findingID string) (suppress.State, error)
}

// Notes reads one finding's unexpired notes. note.Service implements it.
type Notes interface {
	ForSubject(ctx context.Context, kind, subjectID string) ([]note.Note, error)
}

// ScoreLogicReader reads which enrichment logic a finding's stored verdict was
// computed under. enrichcache.Service implements it.
type ScoreLogicReader interface {
	ScoreLogic(ctx context.Context, findingID string) (enrichcache.ScoreLogic, error)
}

// Requeuer queues a fresh decision for a finding. jobs.Enqueuer implements
// it.
type Requeuer interface {
	RequeueDecide(ctx context.Context, f finding.Finding) error
}

// Installs reads where a package or container image is installed, and the
// internet exposure of the workloads that run an image. asset.Service
// implements it.
type Installs interface {
	Locations(ctx context.Context, id string, f asset.LocationsFilter) (asset.Locations, error)
	ExposureAssessByIDs(ctx context.Context, ids []string) (map[string]asset.ExposureAssessment, error)
}

type Service struct {
	findings     Findings
	context      ContextBuilder
	reason       Reasoner
	factors      FactorReader
	suppressions Suppressions     // nil => suppression standing unknown
	notes        Notes            // nil => notes unknown
	scoreLogic   ScoreLogicReader // nil => score logic version unknown
	// ownership and resourceFindings serve the code-to-cloud links; nil =>
	// links unknown.
	ownership        OwnershipEdges
	resourceFindings ResourceFindings
	installs         Installs      // nil => install locations unknown
	inventory        Inventory     // nil => the resource is linked unread
	supersessions    Supersessions // nil => supersessions unknown
	requeue          Requeuer      // nil => a stale plan is shown stale, not requeued
	reasoning        bool          // an LLM is configured, so a decision can be made again
}

func NewService(f Findings, c ContextBuilder, r Reasoner, fr FactorReader) *Service {
	return &Service{findings: f, context: c, reason: r, factors: fr}
}

// WithSuppressions wires the suppression read, so the detail view's
// Suppress/Unsuppress toggle reflects the finding's real standing.
func (s *Service) WithSuppressions(sp Suppressions) *Service { s.suppressions = sp; return s }

// WithInstalls wires the install-locations read the Where summary of a
// package or container image finding names. Without it they are unknown.
func (s *Service) WithInstalls(i Installs) *Service { s.installs = i; return s }

// WithRequeuer wires the decision requeue a stale plan triggers; reasoning
// says whether an LLM is configured to make the decision again.
func (s *Service) WithRequeuer(r Requeuer, reasoning bool) *Service {
	s.requeue, s.reasoning = r, reasoning
	return s
}

// WithNotes wires the notes read. Without it NotesKnown is false.
func (s *Service) WithNotes(n Notes) *Service { s.notes = n; return s }

// WithScoreLogic wires the score logic version read. Without it
// ScoreLogicKnown is false.
func (s *Service) WithScoreLogic(r ScoreLogicReader) *Service { s.scoreLogic = r; return s }

// Context assembles the full detail for one finding. The finding must exist
// (propagates finding.ErrNotFound); reasoning and factors degrade gracefully —
// a not-yet-reasoned or not-yet-enriched finding still returns its graph context.
func (s *Service) Context(ctx context.Context, id string) (FindingContext, error) {
	f, err := s.findings.Get(ctx, id)
	if err != nil {
		return FindingContext{}, fmt.Errorf("Context: %w", err)
	}

	// The three reads below are independent: context (blast + peers) is the
	// critical path, while reasoning and factors are best-effort. Run all three
	// concurrently — the critical path determines wall-clock time.
	var (
		pack    respond.ContextPack
		packErr error

		reasonEntry  reasoncache.Entry
		reasonRead   bool
		factors      []enrich.Factor
		factorsAsOf  time.Time
		factorsKnown bool

		suppression      suppress.State
		suppressionKnown bool

		notes      []note.View
		notesKnown bool

		codeLinks      []CodeLink
		codeLinksKnown bool

		runnerExposure      map[string]asset.ExposureAssessment
		runnerExposureKnown bool

		installs      *asset.Locations
		installsKnown bool

		scoreLogic      enrichcache.ScoreLogic
		scoreLogicKnown bool

		resourceGone bool

		supersession      supersede.Links
		supersessionKnown bool

		wg sync.WaitGroup
	)

	logger := log.FromContext(ctx)

	var ownerLink *OwnerLink
	wg.Add(11)
	go func() {
		defer wg.Done()
		// Critical path: a panic here must fail the request, not crash the pod.
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: context build panicked")
				packErr = fmt.Errorf("Context: panic building context: %v", r)
			}
		}()
		pack, packErr = s.context.Context(ctx, f)
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: reasoning read panicked; skipped")
			}
		}()
		entry, err := s.reason.Get(ctx, id)
		switch {
		case err == nil:
			reasonEntry, reasonRead = entry, true
		case errors.Is(err, reasoncache.ErrNotFound):
			reasonRead = true // never reasoned: a real answer, not a failed read
		default:
			logger.Warn().Err(err).Str("finding_id", id).Msg("findingctx: reasoning read failed; reasoning unknown")
		}
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: factors read panicked; skipped")
			}
		}()
		fs, asOf, err := s.factors.FactorsAsOf(ctx, id)
		if err != nil {
			logger.Warn().Err(err).Str("finding_id", id).Msg("findingctx: factors read failed; factors unknown")
			return
		}
		factors, factorsAsOf, factorsKnown = fs, asOf, true
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: suppression read panicked; standing unknown")
			}
		}()
		if s.suppressions == nil {
			return
		}
		st, err := s.suppressions.State(ctx, id)
		if err != nil {
			// Unknown, not "not suppressed": the response says so (suppression_known).
			logger.Warn().Err(err).Str("finding_id", id).Msg("findingctx: suppression read failed; standing unknown")
			return
		}
		suppression, suppressionKnown = st, true
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: notes read panicked; notes unknown")
			}
		}()
		if s.notes == nil {
			return
		}
		ns, err := s.notes.ForSubject(ctx, note.SubjectFinding, id)
		if err != nil {
			// Unknown, not "no notes": the response says so (notes_known).
			logger.Warn().Err(err).Str("finding_id", id).Msg("findingctx: notes read failed; notes unknown")
			return
		}
		notes, notesKnown = note.Views(ns), true
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: code links read panicked; links unknown")
			}
		}()
		links, known, err := s.codeLinks(ctx, f)
		if err != nil {
			// Unknown, not "no code link": the response says so (code_links_known).
			logger.Warn().Err(err).Str("finding_id", id).Msg("findingctx: code links read failed; links unknown")
		}
		codeLinks, codeLinksKnown = links, known
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: installs read panicked; installs unknown")
			}
		}()
		loc, err := s.readInstalls(ctx, f)
		if err != nil {
			// Unknown, not "installed nowhere": the summary says so.
			logger.Warn().Err(err).Str("finding_id", id).Msg("findingctx: installs read failed; installs unknown")
			return
		}
		installs, installsKnown = loc, loc != nil
		runnerExposure, runnerExposureKnown = s.readRunnerExposure(ctx, f, loc)
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: owner repository read panicked; not named")
			}
		}()
		link, err := s.ownerLink(ctx, f)
		if err != nil {
			// The owner line then names no repository, rather than guess one.
			logger.Warn().Err(err).Str("finding_id", id).Msg("findingctx: owner repository read failed; not named")
		}
		ownerLink = link
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: score logic read panicked; version unknown")
			}
		}()
		if s.scoreLogic == nil {
			return
		}
		sl, err := s.scoreLogic.ScoreLogic(ctx, id)
		if err != nil {
			// Unknown, not "current": the response says so (score_logic_known).
			logger.Warn().Err(err).Str("finding_id", id).Msg("findingctx: score logic read failed; version unknown")
			return
		}
		scoreLogic, scoreLogicKnown = sl, true
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: resource read panicked; resource linked")
			}
		}()
		gone, err := s.resourceMissing(ctx, f)
		if err != nil {
			// Unread, not missing: the resource keeps its link.
			logger.Warn().Err(err).Str("finding_id", id).Msg("findingctx: resource read failed; resource linked")
		}
		resourceGone = gone
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger.Error().Any("panic", r).Str("finding_id", id).Msg("findingctx: supersession read panicked; supersessions unknown")
			}
		}()
		l, known, err := s.readSupersession(ctx, id)
		if err != nil {
			// Unknown, not "never superseded": the response says so (supersession_known).
			logger.Warn().Err(err).Str("finding_id", id).Msg("findingctx: supersession read failed; supersessions unknown")
		}
		supersession, supersessionKnown = l, known
	}()
	wg.Wait()

	if packErr != nil {
		return FindingContext{}, fmt.Errorf("Context: %w", packErr)
	}

	out := FindingContext{
		ContextPack: pack, Factors: factors, FactorsAsOf: factorsAsOf, Narrative: buildNarrative(pack),
		Suppression: suppression, SuppressionKnown: suppressionKnown,
		Notes: notes, NotesKnown: notesKnown,
		CodeLinks: codeLinks, CodeLinksKnown: codeLinksKnown,
		Installs: installs, InstallsKnown: installsKnown,
		RunnerExposure: runnerExposure, RunnerExposureKnown: runnerExposureKnown,
		OwnerLink:  ownerLink,
		ScoreLogic: scoreLogic, ScoreLogicKnown: scoreLogicKnown,
		Supersession: supersession, SupersessionKnown: supersessionKnown,
	}
	out.FactorsKnown = factorsKnown
	out.ReasoningStatus = reasoningStatus(reasonRead, reasonEntry)
	out.ReasoningKnown = out.ReasoningStatus == ReasoningReasoned
	if out.ReasoningKnown {
		out.Reasoning = &Reasoning{
			ActionClass: reasonEntry.ActionClass,
			// A cached plan recorded before plans were cleaned reads clean.
			Summary:          respond.CleanPlanText(reasonEntry.Summary),
			Rationale:        respond.CleanPlanText(reasonEntry.Rationale),
			Outcome:          reasonEntry.Outcome,
			ConfidenceBand:   reasonEntry.ConfidenceBand,
			ConfidenceScore:  reasonEntry.ConfidenceScore,
			EffectiveN:       reasonEntry.EffectiveN,
			SampleCount:      reasonEntry.SampleCount,
			BlastRadius:      reasonEntry.BlastRadius,
			BlastRadiusKnown: reasonEntry.BlastRadiusKnown,
			CoVeConcerns:     reasonEntry.CoVeConcerns,
			// Recompute the safety band live from the pack's current impact + the
			// cached action class, so the band the detail view shows always matches
			// the dependents/usage evidence beside it (the cached band can lag a
			// graph change until the next reasoning sweep). Falls back to the cached
			// band only if the finding has no live impact context.
			SafetyBand: liveSafetyBand(reasonEntry, pack),
			DecidedAt:  reasonEntry.DecidedAt,
		}
		reconcileBlast(out.Reasoning, pack.Blast)
		withdrawRepoBlast(out.Reasoning, f)
		s.markStale(ctx, f, out.Reasoning, reasonEntry, suppressionKnown && suppression.Suppressed, requeueAllowed(ctx))
	}
	_, scoped := estatescope.From(ctx)
	out.Where = buildWhere(out, scoped)
	if resourceGone {
		out.Where = withoutResourceLinks(out.Where, f.ResourceID)
	}
	return out, nil
}

// maxWhereImages bounds the images the installs read returns: the summary
// names a few and counts the rest, as the finding page's install list does.
const maxWhereImages = asset.DefaultLocationImages

// readInstalls reads where a package or container image finding's resource
// is installed, limited to an account-limited caller's accounts. It returns
// nil and no error for any other finding, or when no reader is wired.
func (s *Service) readInstalls(ctx context.Context, f finding.Finding) (*asset.Locations, error) {
	kind := whereKind(f)
	if s.installs == nil || f.ResourceID == "" || (kind != WhereKindPackage && kind != WhereKindImage) {
		return nil, nil
	}
	filter := asset.LocationsFilter{Limit: maxWhereImages}
	if scope, ok := estatescope.From(ctx); ok {
		// An empty AccountIn is no limit at all, so a scope of no accounts
		// reads nothing: the installs stay unknown rather than estate-wide.
		if filter.AccountIn = scope.Accounts(); len(filter.AccountIn) == 0 {
			return nil, nil
		}
	}
	loc, err := s.installs.Locations(ctx, f.ResourceID, filter)
	if err != nil {
		return nil, fmt.Errorf("readInstalls: %w", err)
	}
	return &loc, nil
}

// readRunnerExposure grades the internet exposure of the workloads an image
// finding's installs read lists as running it: an image has no exposure of
// its own, so its exposure is theirs. known is false for any other finding,
// for no installs read, and when the read failed.
func (s *Service) readRunnerExposure(ctx context.Context, f finding.Finding, loc *asset.Locations) (map[string]asset.ExposureAssessment, bool) {
	if loc == nil || whereKind(f) != WhereKindImage {
		return nil, false
	}
	ids := runnerIDs(*loc)
	if len(ids) == 0 {
		return map[string]asset.ExposureAssessment{}, true
	}
	got, err := s.installs.ExposureAssessByIDs(ctx, ids)
	if err != nil {
		// Unknown, not "no workload is exposed": the summary says so.
		log.FromContext(ctx).Warn().Err(err).Str("finding_id", f.ID).Msg("findingctx: runner exposure read failed; exposure unknown")
		return nil, false
	}
	return got, true
}

// reconcileBlast withdraws a recorded blast radius of zero that the live walk
// contradicts. The decision and this view walk the graph separately (the worker
// over its in-memory topology, this read over ClickHouse), so a decision can
// record "touches nothing" for a resource whose live walk reaches assets. Which
// walk is right is not knowable here, and zero is the reading most likely to get
// a risky change approved, so the decision's count becomes unknown instead. A
// non-zero recorded count that differs from the live one is an older but
// plausible measurement and stands. A zero also cannot stand beside a live
// walk that measured nothing: a recorded zero for a type the graph does not
// walk was never a measurement, and a failed live walk cannot vouch for one.
//
// A known recorded radius of a resource whose live walk is a floor
// (BlastSummary.LowerBound) is a floor too: both walk the same identities.
func reconcileBlast(r *Reasoning, live respond.BlastSummary) {
	if r.BlastRadiusKnown && live.Known && live.LowerBound != "" {
		r.BlastRadiusLowerBoundReason = live.LowerBound
	}
	if !r.BlastRadiusKnown || r.BlastRadius != 0 {
		return
	}
	switch {
	case live.Known && live.Count > 0:
		r.BlastRadiusKnown, r.BlastRadiusUnmeasuredReason = false, "the live blast walk reaches assets the decision did not"
	case !live.Known && live.UnmeasuredReason != "":
		r.BlastRadiusKnown, r.BlastRadiusUnmeasuredReason = false, live.UnmeasuredReason
	case !live.Known:
		r.BlastRadiusKnown, r.BlastRadiusUnmeasuredReason = false, "blast walk failed"
	}
}

// withdrawRepoBlast reads a recorded blast radius as unmeasured for a finding
// whose resource's reach is not its own (finding.RepoBlastNotItsOwn): a
// decision recorded before that rule counted the repository's CI graph, which
// is not what a leaked key or a declaration in code reaches.
func withdrawRepoBlast(r *Reasoning, f finding.Finding) {
	if why := finding.RepoBlastNotItsOwn(f); why != "" {
		r.BlastRadius, r.BlastRadiusKnown = 0, false
		r.BlastRadiusUnmeasuredReason, r.BlastRadiusLowerBoundReason = why, ""
	}
}

// liveSafetyBand recomputes the safety band from the finding's current impact and
// the cached action class, keeping the displayed band consistent with the live
// dependents/usage evidence rendered next to it.
func liveSafetyBand(e reasoncache.Entry, pack respond.ContextPack) string {
	return respond.SafetyBandFor(respond.ActionClass(e.ActionClass), pack)
}

// reasoningStatus classifies the reasoning read: read is whether it
// succeeded. A cache row with no action is no decision either.
func reasoningStatus(read bool, e reasoncache.Entry) string {
	switch {
	case !read:
		return ReasoningUnread
	case e.ActionClass == "":
		return ReasoningNotYet
	}
	return ReasoningReasoned
}
