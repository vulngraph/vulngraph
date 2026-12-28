package assetctx

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Dependencies (consumer-defined interfaces, satisfied by the real services).
type (
	// BlastReader walks the blast radius. asset.Service implements it.
	BlastReader interface {
		BlastRadius(ctx context.Context, seedID string, maxDepth int) (asset.BlastRadius, error)
	}
	// FindingLister lists findings. finding.Service implements it.
	FindingLister interface {
		List(ctx context.Context, f finding.Filter) ([]finding.Finding, error)
	}
	// Suppressions reads the suppressions of a set of findings, expired ones
	// included, and judges expiry on the service clock. suppress.Service
	// implements it.
	Suppressions interface {
		ByFindingIDs(ctx context.Context, findingIDs []string) ([]suppress.Suppression, error)
		ExpiredNow(sup suppress.Suppression) bool
	}
	// Notes reads a subject's unexpired notes. note.Service implements it.
	Notes interface {
		ForSubject(ctx context.Context, kind, subjectID string) ([]note.Note, error)
	}
	// Knowledge reads the declared knowledge claims about an asset that the
	// caller may see. note.Service implements it.
	Knowledge interface {
		KnowledgeFor(ctx context.Context, assetID, accountID string, repos []note.RepoCandidate) (*note.Knowledge, error)
	}
	// FixLocations says where an asset would be fixed, which names the repos that
	// declare it. asset.Service implements it.
	FixLocations interface {
		FixLocation(ctx context.Context, a asset.Asset, tagKeys []string) (asset.FixLocation, error)
	}
	// RuntimeEvents reads the sensor events reported for an asset over the last
	// runtimeevent.Retention. runtimeevent.Reader implements it.
	RuntimeEvents interface {
		ForAsset(ctx context.Context, a asset.Asset) (runtimeevent.SummaryPage, error)
	}
)

// RuntimeEventsNote is attached to every bundle that carries runtime events.
const RuntimeEventsNote = "Runtime events are samples (at most 256 kept per workload, sensor and hour), not counts; " +
	"an asset with no events is not evidence that its workload is quiet."

// maxBundleRuntimeRules is how many of the first rules, most severe first, a bundle
// carries; the investigation reaches assistants whole, so it is bounded here.
const maxBundleRuntimeRules = 20

// Service assembles asset context.
type Service struct {
	assets          BlastReader
	findings        FindingLister
	suppressions    Suppressions // nil => suppression standing unknown
	notes           Notes        // nil => notes unknown
	knowledge       Knowledge    // nil => declared knowledge unknown
	fixes           FixLocations // nil => the repos' own claims are not in the knowledge block
	tagKeys         []string
	events          RuntimeEvents // nil => runtime events unknown
	workloads       *workloadReader
	impact          ImpactAssets              // nil => runtime impact unknown (runtime_impact.go)
	packageFindings PackageFindings           // nil => findings on an image's or VM's packages unknown
	risk            RiskReader                // nil => the reachable assets' risk is unknown
	counts          FindingCounter            // nil => a full findings page is counted as a floor
	advisories      asset.AdvisoryCheckReader // nil => the finding count is given as read
}

func NewService(assets BlastReader, findings FindingLister) *Service {
	return &Service{assets: assets, findings: findings}
}

// FindingCounter counts a resource's open findings in one read.
// finding.Service implements it.
type FindingCounter interface {
	OpenCountsByResource(ctx context.Context, resourceID string) (finding.ResourceCounts, error)
}

// WithFindingCounts wires the one-read count investigate_resource states past
// its listed page. Without it a full page reads as a lower bound.
func (s *Service) WithFindingCounts(c FindingCounter) *Service {
	s.counts = c
	return s
}

// WithRisk wires the finding rollup the reachable assets are ranked by.
// Without it they are listed unranked with blast_radius_risk_known=false.
func (s *Service) WithRisk(r RiskReader) *Service {
	s.risk = r
	return s
}

// WithSuppressions wires the suppression read. Without it every finding
// reports suppression_known=false.
func (s *Service) WithSuppressions(sp Suppressions) *Service {
	s.suppressions = sp
	return s
}

// WithNotes wires the notes read. Without it every investigation reports
// notes_known=false.
func (s *Service) WithNotes(n Notes) *Service {
	s.notes = n
	return s
}

// WithKnowledge wires the declared-knowledge read. Without it every
// investigation reports knowledge known=false.
func (s *Service) WithKnowledge(k Knowledge) *Service {
	s.knowledge = k
	return s
}

// WithFixLocations wires the read that names the repos declaring an asset, so
// the knowledge block carries what each declares about itself.
func (s *Service) WithFixLocations(f FixLocations, tagKeys []string) *Service {
	s.fixes, s.tagKeys = f, tagKeys
	return s
}

// WithAdvisoryChecks wires the advisory-check read of a package or a
// repository's packages: with any not checked, the summary's finding count
// is a floor and says which. Without it the count is given as read.
func (s *Service) WithAdvisoryChecks(r asset.AdvisoryCheckReader) *Service {
	s.advisories = r
	return s
}

// WithRuntimeEvents wires the runtime events read. Without it every
// investigation reports runtime_events_known=false.
func (s *Service) WithRuntimeEvents(e RuntimeEvents) *Service {
	s.events = e
	return s
}

// WithWorkloads wires what a Kubernetes workload's investigation needs beyond
// the workload row: its pods, the paths leading to it and the findings on its
// images' packages. Without it a workload is investigated as a bare asset.
func (s *Service) WithWorkloads(g WorkloadGraph, f ResourceFindings) *Service {
	s.workloads = &workloadReader{graph: g, findings: f}
	return s
}

// Annotate attaches each finding's suppression standing. A failed suppression
// read leaves every row with suppression_known=false rather than failing the
// list or reading as "nothing is suppressed".
func (s *Service) Annotate(ctx context.Context, fs []finding.Finding) []FindingView {
	views, _ := s.annotate(ctx, fs)
	return views
}

func (s *Service) annotate(ctx context.Context, fs []finding.Finding) ([]FindingView, bool) {
	rows, known := s.standings(ctx, fs)
	if !known {
		return Unmeasured(fs), false
	}
	out := make([]FindingView, len(fs))
	for i, f := range fs {
		suppressed, expired := false, false
		out[i] = FindingView{Finding: f, SuppressionKnown: true}
		if row, ok := rows[f.ID]; ok {
			expired = s.suppressions.ExpiredNow(row)
			suppressed = !expired
			out[i].Suppression = &SuppressionDetail{Reason: row.Reason, SuppressedBy: row.SuppressedBy, ExpiresAt: row.ExpiresAt}
		}
		out[i].IsSuppressed, out[i].ExceptionExpired = &suppressed, &expired
	}
	return out, true
}

// Unmeasured wraps findings whose suppression standing could not be read:
// suppression_known=false and no flag asserted.
func Unmeasured(fs []finding.Finding) []FindingView {
	out := make([]FindingView, len(fs))
	for i, f := range fs {
		out[i] = FindingView{Finding: f}
	}
	return out
}

// standings reads the suppression rows by finding id. known is false when no
// source is wired or the read failed.
func (s *Service) standings(ctx context.Context, fs []finding.Finding) (map[string]suppress.Suppression, bool) {
	if s.suppressions == nil {
		return nil, false
	}
	if len(fs) == 0 {
		return map[string]suppress.Suppression{}, true
	}
	ids := make([]string, len(fs))
	for i, f := range fs {
		ids[i] = f.ID
	}
	list, err := s.suppressions.ByFindingIDs(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("assetctx: suppression read failed; suppression_known=false")
		return nil, false
	}
	rows := make(map[string]suppress.Suppression, len(list))
	for _, row := range list {
		rows[row.FindingID] = row
	}
	return rows, true
}

// Investigate assembles the context for a resolved asset. A section whose read
// failed is reported known=false with no value: an empty finding list, a zero
// reach or an unflagged finding from a failed read would read as "nothing
// wrong here".
func (s *Service) Investigate(ctx context.Context, a asset.Asset, m alertctx.Match, maxBR int) map[string]any {
	out := map[string]any{
		"asset":      a,
		"resolution": map[string]any{"match_type": m.MatchType, "confidence": m.Confidence},
	}

	findingsPart := "findings unavailable"
	riskPart := "finding risk unmeasured"
	raw, tally, findingsErr := s.assetFindings(ctx, a)
	if findingsErr != nil {
		log.FromContext(ctx).Warn().Err(findingsErr).Str("asset_id", a.ID).Msg("assetctx: investigate findings unavailable")
		out["findings_known"], out["findings_reason"] = false, "the findings read failed"
	} else {
		views, suppressionKnown := s.annotate(ctx, raw)
		var suppressedCount, expiredCount int
		for _, v := range views {
			if v.IsSuppressed != nil && *v.IsSuppressed {
				suppressedCount++
			}
			if v.ExceptionExpired != nil && *v.ExceptionExpired {
				expiredCount++
			}
		}
		out["findings"], out["findings_known"] = views, true
		out["suppression_known"] = suppressionKnown
		lowerBound := ""
		advisory := s.advisoryFloor(ctx, a)
		if why := countFloorReason(tally.complete, advisory); why != "" {
			out["findings_count_at_least"], out["findings_count_at_least_reason"] = true, why
			lowerBound = "at least "
		}
		out["findings_count"] = tally.total
		findingsPart = fmt.Sprintf("%s%d findings (%d critical, %d KEV", lowerBound, tally.total, tally.critical, tally.kev)
		// Suppression standing is read for the listed findings only.
		listedNote := ""
		if tally.total > len(views) {
			listedNote = fmt.Sprintf(" of the %d listed", len(views))
		}
		if suppressionKnown {
			findingsPart += fmt.Sprintf(", %d suppressed, %d expired exceptions%s", suppressedCount, expiredCount, listedNote)
		} else {
			out["suppression_reason"] = "the suppression read failed; no finding's suppression standing is asserted"
		}
		findingsPart += ")"
		if advisory != "" {
			findingsPart += "; " + advisory
		}
		riskPart = findingRiskPart(raw, !tally.complete || advisory != "")
		if len(raw) > 0 && asset.RiskHeldByPackages(a.Type) {
			// An image's own findings are not its risk: the findings on the
			// packages it ships are, and they are counted apart.
			riskPart = "own findings only, not the image's risk: " + riskPart
		}
	}

	if asset.HasPackageList(a.Type) {
		if findingsErr == nil && len(raw) == 0 {
			findingsPart = "no findings on the asset itself"
		}
		findingsPart += "; " + s.addPackageFindings(ctx, out, a)
	}

	s.addNotes(ctx, out, a.ID)
	if k := s.knowledgeBlock(ctx, a); k != nil {
		out["knowledge"] = k
	}
	eventsPart := s.addRuntimeEvents(ctx, out, a)

	blastPart := s.addBlast(ctx, out, a, maxBR)

	out["investigation_summary"] = fmt.Sprintf("%s %s (%s) — %s, %s%s",
		a.Type, a.Name, riskPart, findingsPart, blastPart, eventsPart)
	return out
}

// countUnreadPastList is findings_count_at_least_reason when no count was
// read past the listed findings.
const countUnreadPastList = "no count was read past the listed findings"

// countFloorReason is why the finding count is a floor, or "": the count was
// not read past the list, and the advisory check (advisoryFloor) did not
// reach every package. Both are named when both hold.
func countFloorReason(complete bool, advisory string) string {
	var why []string
	if !complete {
		why = append(why, countUnreadPastList)
	}
	if advisory != "" {
		why = append(why, advisory)
	}
	return strings.Join(why, "; ")
}

// advisoryFloor says why a package's or a repository's finding count is a
// floor: not every package was checked against advisories (the asset page's
// and get_asset_context's advisory_check), so findings may be missing. "" when
// every package was checked, or no check applies or is wired.
func (s *Service) advisoryFloor(ctx context.Context, a asset.Asset) string {
	if s.advisories == nil {
		return ""
	}
	check, ok, err := s.advisories.AdvisoryCheck(ctx, a)
	switch {
	case err != nil:
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: advisory check unreadable; finding count is a floor")
		return "not a clean count: whether its packages were checked against advisories could not be read"
	case !ok || check.State == asset.AdvisoryChecked:
		return ""
	case check.Reason == "":
		return "not a clean count: " + asset.NotCheckedReason
	}
	return "not a clean count: " + check.Reason
}

// findingRiskPart names the asset's risk the way the asset page does: its
// worst enriched finding score (max_score). The stored Asset.RiskScore is the
// graph's severity floor, 0 below high, so printing it as "risk score 0/100"
// beside a scored medium finding reads as "no risk". An unenriched finding
// (never enriched) is not a measured 0 either, but an enriched one scored 0
// is: enrichment state, not the score, says which.
func findingRiskPart(fs []finding.Finding, atLeast bool) string {
	if len(fs) == 0 {
		return "no findings on the asset"
	}
	now := time.Now()
	var worst uint8
	enriched := false
	for _, f := range fs {
		if f.Score > 0 || f.EnrichmentStateAt(now) != finding.StateNeverEnriched {
			enriched = true
			worst = max(worst, f.Score)
		}
	}
	if !enriched {
		return "finding risk unmeasured: no finding is scored yet"
	}
	if atLeast {
		return fmt.Sprintf("worst finding score at least %d/100", worst)
	}
	return fmt.Sprintf("worst finding score %d/100", worst)
}

// knowledgeBlock reads the declared knowledge about an asset, with what the repos
// that declare it say about themselves. An account-limited caller gets none of those
// repos, as it gets no fix_location; a fix location that cannot be read is said so.
func (s *Service) knowledgeBlock(ctx context.Context, a asset.Asset) *note.Knowledge {
	var repos []note.RepoCandidate
	reposKnown := true
	if _, scoped := estatescope.From(ctx); !scoped && s.fixes != nil {
		fl, err := s.fixes.FixLocation(ctx, a, s.tagKeys)
		reposKnown = err == nil && fl.Known
		repos = repoCandidates(fl)
	}
	k := note.BlockFor(ctx, s.knowledge, a.ID, a.AccountID, repos)
	if !reposKnown {
		k = note.ReposUnread(k)
	}
	return k
}

// addNotes sets the asset's notes on the bundle. A failed or unwired read is
// notes_known=false with no notes key: an empty list would read as "nobody
// has said anything about this asset". Notes are context only and never
// enter the summary or any count.
func (s *Service) addNotes(ctx context.Context, out map[string]any, assetID string) {
	out["notes_known"] = false
	if s.notes == nil {
		return
	}
	notes, err := s.notes.ForSubject(ctx, note.SubjectAsset, assetID)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetID).Msg("assetctx: notes read failed; notes_known=false")
		out["notes_reason"] = "the notes read failed"
		return
	}
	out["notes"], out["notes_known"] = note.Views(notes), true
}

// addRuntimeEvents sets the asset's runtime events on the bundle. A failed or
// unwired read is runtime_events_known=false with no runtime_events key: an
// empty list would read as "no runtime events". It returns the neutral summary
// clause, empty unless events were read and found; the events never enter a
// count that reads as a risk verdict.
func (s *Service) addRuntimeEvents(ctx context.Context, out map[string]any, a asset.Asset) string {
	out["runtime_events_known"] = false
	if s.events == nil {
		out["runtime_events_reason"] = "no runtime event source is configured"
		return ""
	}
	page, err := s.events.ForAsset(ctx, a)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: runtime events read failed; runtime_events_known=false")
		out["runtime_events_reason"] = "the runtime events read failed"
		return ""
	}
	sums, more := page.Rules, page.More
	if len(sums) > maxBundleRuntimeRules {
		sums, more = sums[:maxBundleRuntimeRules], true
	}
	out["runtime_events"], out["runtime_events_known"] = runtimeevent.Views(sums), true
	out["runtime_events_note"] = RuntimeEventsNote
	if page.Impact != nil {
		out["runtime_impact"] = page.Impact.View()
	}
	out["runtime_expectations_known"] = page.ExpectationsKnown
	if !page.ExpectationsKnown {
		out["runtime_expectations_reason"] = "the expected marks could not be read; no rule is shown as expected"
	}
	atLeast := ""
	if more {
		out["runtime_events_count_at_least"] = true
		atLeast = "at least "
	}
	if len(sums) == 0 {
		return ""
	}
	part := fmt.Sprintf("; runtime events seen for %s%d rules in 7 days", atLeast, len(sums))
	if len(sums) == 1 && !more {
		part = "; runtime events seen for 1 rule in 7 days"
	}
	if n := expectedCount(sums); page.ExpectationsKnown && n > 0 {
		part += fmt.Sprintf(", %d marked expected", n)
	}
	return part
}

// expectedCount is how many rules a person confirmed expected and that have not lapsed.
func expectedCount(sums []runtimeevent.RuleSummary) int {
	n := 0
	for _, s := range sums {
		if s.Expected != nil && s.Expected.Counts() {
			n++
		}
	}
	return n
}

// ReachableFrom is the blast radius without its seed: the walk returns the
// seed itself among its assets, and an asset is not part of its own blast
// radius.
func ReachableFrom(br asset.BlastRadius, seedID string) []asset.Asset {
	out := make([]asset.Asset, 0, len(br.Assets))
	for _, a := range br.Assets {
		if a.ID != seedID {
			out = append(out, a)
		}
	}
	return out
}

// addBlast sets the reach sections and returns the summary clause. A workload's
// own row has no outgoing edges, so its reach is read through its pods.
func (s *Service) addBlast(ctx context.Context, out map[string]any, a asset.Asset, maxBR int) string {
	if s.workloads != nil && isWorkload(a) {
		return s.addWorkloadBlast(ctx, out, a, maxBR)
	}
	br, err := s.assets.BlastRadius(ctx, a.ID, graphschema.BlastDepthBySeed)
	if reason := asset.BlastUnmeasuredReason(err); reason != "" {
		out["blast_radius_known"], out["blast_radius_reason"] = false, reason
		return "blast radius unmeasured (" + reason + ")"
	}
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: investigate blast radius unavailable")
		out["blast_radius_known"], out["blast_radius_reason"] = false, "the blast-radius walk failed"
		return "blast radius unavailable"
	}
	out["blast_radius_depth"] = br.MaxDepth
	return s.setBlast(ctx, out, ReachableFrom(br, a.ID), br.Truncated, br.LowerBound, br.Edges, []string{a.ID}, maxBR)
}

// setBlast writes the reach fields for a list of reachable assets, the
// listed ones worst finding first (RankReachable). lowerBound is the walk's
// asset.BlastRadius.LowerBound. The edges served are those on the paths from
// the seeds to the listed assets (pathEdges), so max_blast_radius bounds them
// too; blast_radius_edges_total counts the walk's.
func (s *Service) setBlast(ctx context.Context, out map[string]any, reachable []asset.Asset, truncated bool, lowerBound string, edges []asset.Edge, seeds []string, maxBR int) string {
	rows, riskKnown, _ := RankReachable(ctx, s.risk, reachable, maxBR)
	out["blast_radius_known"] = true
	out["blast_radius_count"] = len(reachable)
	out["blast_radius_truncated"] = truncated
	out["blast_radius_assets"] = rows
	out["blast_radius_risk_known"] = riskKnown
	served := pathEdges(edges, seeds, rows)
	out["blast_radius_edges"] = served
	out["blast_radius_edges_total"] = len(edges)
	out["blast_radius_edges_cut"] = len(served) < len(edges)
	SetBlastLowerBound(out, asset.BlastRadius{LowerBound: lowerBound})
	atLeast := ""
	if truncated || lowerBound != "" {
		atLeast = "at least "
	}
	clause := fmt.Sprintf("blast radius reaches %s%d assets", atLeast, len(reachable))
	if lowerBound != "" {
		clause += " (" + lowerBound + ")"
	}
	return clause
}

// SetBlastLowerBound writes whether a known blast radius is only a floor:
// blast_radius_lower_bound, always, and blast_radius_lower_bound_reason when
// it is one (asset.BlastRadius.LowerBound).
func SetBlastLowerBound(out map[string]any, br asset.BlastRadius) {
	out["blast_radius_lower_bound"] = br.LowerBound != ""
	if br.LowerBound != "" {
		out["blast_radius_lower_bound_reason"] = br.LowerBound
	}
}

// repoCandidates names the repos a fix location lists, marking those in its top confidence tier.
func repoCandidates(fl asset.FixLocation) []note.RepoCandidate {
	out := make([]note.RepoCandidate, len(fl.Repos))
	for i, r := range fl.Repos {
		out[i] = note.RepoCandidate{Name: r.Repo, Strongest: r.Confidence == fl.Repos[0].Confidence}
	}
	return out
}
