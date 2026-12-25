package respond

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// DecisionLister reads the agent decision trail. CHRepo implements it.
type DecisionLister interface {
	ListDecisions(ctx context.Context, cursorTS time.Time, cursorID string, limit int, filter DecisionFilter) ([]AuditEvent, error)
	DecisionsSummary(ctx context.Context) (DecisionsSummary, error)
	// EscalationHotspots is the audit-trail count of findings escalated
	// repeatedly in the hotspot window, read on every summary.
	EscalationHotspots(ctx context.Context) ([]EscalationHotspot, error)
}

// Findings resolves a decision's opaque target id to human-readable context.
// finding.Service implements it.
type Findings interface {
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// RemediationGuide describes the executor action, if any, that would carry out
// actionClass on the finding's resource. Wire it with RemediationGuideFunc.
type RemediationGuide interface {
	Guide(f finding.Finding, actionClass string) (Remediation, bool)
}

// RemediationGuideFunc adapts a closure to RemediationGuide, so cmd/graph can
// translate executor.GuideFor without this package importing executor.
type RemediationGuideFunc func(f finding.Finding, actionClass string) (Remediation, bool)

func (fn RemediationGuideFunc) Guide(f finding.Finding, actionClass string) (Remediation, bool) {
	return fn(f, actionClass)
}

type Handler struct {
	decisions DecisionLister
	findings  Findings
	guide     RemediationGuide
	current   CurrentPlans
}

// CurrentPlans reads the decisions pending now (reasoncache.Service), so a
// trail row offers an approval only while it is the plan the queue shows.
type CurrentPlans interface {
	PendingFor(ctx context.Context, findingIDs []string) ([]reasoncache.Entry, error)
}

// WithCurrentPlans wires the pending-decision read behind the trail's
// plan_digest. Without it no trail row offers an approval.
func (h *Handler) WithCurrentPlans(c CurrentPlans) *Handler { h.current = c; return h }

func NewHandler(d DecisionLister, f Findings) *Handler { return &Handler{decisions: d, findings: f} }

// WithRemediationGuide wires the per-decision fix guidance. Optional: without
// it decisions carry no remediation block.
func (h *Handler) WithRemediationGuide(g RemediationGuide) *Handler { h.guide = g; return h }

// DecisionResponse is one decision as the trail returns it.
type DecisionResponse struct {
	ID             string    `json:"id"`
	TS             time.Time `json:"ts"`
	Actor          string    `json:"actor"`
	Action         string    `json:"action"`
	TargetType     string    `json:"target_type,omitempty"`
	TargetID       string    `json:"target_id,omitempty"`
	TargetTitle    string    `json:"target_title,omitempty"`    // resolved finding title
	TargetResource string    `json:"target_resource,omitempty"` // resolved resource id
	// TargetMustFixReason is enrich's compact evidence for why the finding
	// matters ("internet-reachable (2 hops) · KEV · blast 42").
	TargetMustFixReason string `json:"target_must_fix_reason,omitempty"`
	// TargetRemediation is the finding source's own fix advice.
	TargetRemediation string               `json:"target_remediation,omitempty"`
	Remediation       *RemediationResponse `json:"remediation,omitempty"`
	// ConfidenceReason is what the confidence band rested on: cold_start (no
	// outcome history yet for the action class and resource type),
	// thin_history, measured, or unknown when the details do not say.
	ConfidenceReason string `json:"confidence_reason"`
	Details          string `json:"details,omitempty"`
	// PlanDigest identifies the summary and blast radius this row shows
	// (reasoncache.PlanDigest). An approval from the trail sends it, and is
	// refused when the pending decision now shows another plan. Set only on
	// a decision that awaits a person.
	PlanDigest string `json:"plan_digest,omitempty"`
}

// RemediationResponse is the executor action that would carry out the
// decision's plan — present only when one fits the plan's action class and
// the finding's resource type.
// RemediationResponse is the executor action that would carry out a decision.
type RemediationResponse struct {
	Action      string `json:"action"`
	Change      string `json:"change"`
	Destructive bool   `json:"destructive"`
	Reversible  bool   `json:"reversible"`
	Rollback    string `json:"rollback"`
	CLI         string `json:"cli"`
}

// DecisionsPage is one keyset page of the decision trail.
type DecisionsPage struct {
	Items      []DecisionResponse `json:"items"`
	NextCursor string             `json:"next_cursor,omitempty"`
}

// ListDecisions returns the agent decision trail, newest first, one keyset page —
// each decision's opaque target id resolved to its finding title + resource, so
// the trail is human-readable. Route:
// GET /api/decisions?cursor&limit&outcome&action_class&target_id.
//
// outcome and action_class are optional AND-ed filters, applied server-side
// so a filtered view is never silently truncated to whatever page happened to
// be loaded. outcome additionally accepts the two UI-derived groupings
// needs_action and safe_to_fix (see DecisionFilter).
func (h *Handler) ListDecisions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := DecisionsPageLimit
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	filter := DecisionFilter{Outcome: q.Get("outcome"), ActionClass: q.Get("action_class"), TargetID: q.Get("target_id")}
	page, err := h.DecisionsPage(r.Context(), q.Get("cursor"), limit, filter)
	switch {
	case errors.Is(err, ErrInvalidCursor):
		errs.WriteHTTPError(w, errs.InvalidInput("invalid cursor"))
		return
	case errors.Is(err, ErrInvalidFilter):
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("list decisions failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list decisions"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, page)
}

// DecisionsPage reads one keyset page of the decision trail, newest first, with
// each decision's target resolved to its finding title and resource. Both
// transports return it: GET /api/decisions and the MCP list_decisions tool.
func (h *Handler) DecisionsPage(ctx context.Context, cursor string, limit int, filter DecisionFilter) (DecisionsPage, error) {
	// Clamp here, not just in the repo: len(events) == limit below is how a
	// full page is told apart from an exhausted one (whether to emit
	// next_cursor). Comparing against an unclamped limit would make a request
	// over DecisionsPageLimit end its clamped page with no next_cursor,
	// presenting a truncated page as the complete answer.
	if limit <= 0 {
		limit = DecisionsPageLimit
	}
	limit = min(limit, DecisionsPageLimit)
	cursorTS, cursorID, err := decodeCursor(cursor)
	if err != nil {
		return DecisionsPage{}, ErrInvalidCursor
	}
	if filter.Outcome != "" && !ValidOutcomeFilters[filter.Outcome] {
		return DecisionsPage{}, fmt.Errorf("%w: invalid outcome: %s", ErrInvalidFilter, filter.Outcome)
	}
	if filter.ActionClass != "" && !ValidActionClassFilters[filter.ActionClass] {
		return DecisionsPage{}, fmt.Errorf("%w: invalid action_class: %s", ErrInvalidFilter, filter.ActionClass)
	}

	events, err := h.decisions.ListDecisions(ctx, cursorTS, cursorID, limit, filter)
	if err != nil {
		return DecisionsPage{}, fmt.Errorf("DecisionsPage: %w", err)
	}

	// Resolve the page's targets to finding context (best-effort — a missing
	// finding just leaves the row showing its id).
	targets := h.resolve(ctx, events)

	page := DecisionsPage{Items: make([]DecisionResponse, len(events))}
	for i, e := range events {
		f := targets[e.TargetID]
		page.Items[i] = DecisionResponse{
			ID: e.ID, TS: e.TS, Actor: e.Actor, Action: e.Action,
			TargetType: e.TargetType, TargetID: e.TargetID,
			TargetTitle: f.Title, TargetResource: f.ResourceID,
			TargetMustFixReason: f.MustFixReason, TargetRemediation: f.Remediation,
			Remediation:      h.remediation(f, e.Details),
			ConfidenceReason: string(decisionConfidenceReason(e.Details)),
			Details:          cleanDetailsText(e.Details),
			PlanDigest:       planDigestOf(e.TargetID, cleanDetailsText(e.Details)),
		}
	}
	h.keepCurrentPlanDigests(ctx, page.Items)
	if len(events) == limit {
		last := events[len(events)-1]
		page.NextCursor = encodeCursor(last.TS, last.ID)
	}
	return page, nil
}

// keepCurrentPlanDigests keeps a row's plan_digest only while it is what the
// finding's pending decision shows now: the current row of a decision that
// awaits a person. A historic row (an older plan, a conclusion since changed,
// a decision since resolved) carries none, so it offers no approval. A failed
// read, or no reader wired, keeps none: an approval is then made from the
// queue, never against a plan that may be stale.
func (h *Handler) keepCurrentPlanDigests(ctx context.Context, items []DecisionResponse) {
	var ids []string
	for _, it := range items {
		if it.PlanDigest != "" {
			ids = append(ids, it.TargetID)
		}
	}
	if len(ids) == 0 {
		return
	}
	current := map[string]string{} // finding id -> the plan digest its pending decision shows
	if h.current != nil {
		pending, err := h.current.PendingFor(ctx, ids)
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Int("rows", len(ids)).
				Msg("decisions: pending plans unreadable — no trail row offers an approval")
		}
		for _, e := range pending {
			current[e.FindingID] = reasoncache.PlanDigest([]reasoncache.PlanShown{e.Shown()})
		}
	}
	for i := range items {
		if d, ok := current[items[i].TargetID]; !ok || d != items[i].PlanDigest {
			items[i].PlanDigest = ""
		}
	}
}

// cleanDetailsText applies CleanPlanText to the plan text in a recorded
// decision's details (summary, rationale), so a row recorded before the
// reasoner cleaned its plans reads the same as a new one. Details that are not
// a JSON object, or need no cleaning, are returned as they are.
func cleanDetailsText(details string) string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(details), &m); err != nil {
		return details
	}
	changed := false
	for _, k := range []string{"summary", "rationale"} {
		var text string
		if raw, ok := m[k]; !ok || json.Unmarshal(raw, &text) != nil {
			continue
		}
		if clean := CleanPlanText(text); clean != text {
			b, err := json.Marshal(clean)
			if err != nil {
				return details
			}
			m[k], changed = b, true
		}
	}
	if !changed {
		return details
	}
	out, err := json.Marshal(m)
	if err != nil {
		return details
	}
	return string(out)
}

// HotspotResponse is one repeatedly escalated finding.
type HotspotResponse struct {
	TargetID       string    `json:"target_id"`
	TargetTitle    string    `json:"target_title,omitempty"`
	TargetResource string    `json:"target_resource,omitempty"`
	Count          int       `json:"count"`
	Latest         time.Time `json:"latest"`
}

// DecisionsSummaryResponse is the whole-trail aggregate.
type DecisionsSummaryResponse struct {
	Total               int            `json:"total"`
	Observed            int            `json:"observed"`
	Escalated           int            `json:"escalated"`
	Parked              int            `json:"parked_for_approval"`
	SuppressedByVerdict int            `json:"suppressed_by_verdict"`
	QuickWins           int            `json:"quick_wins"`
	UniqueResources     int            `json:"unique_resources"`
	ActionClasses       map[string]int `json:"action_classes"`
	ConfidenceBands     map[string]int `json:"confidence_bands"`
	EscalationReasons   map[string]int `json:"escalation_reasons"`
	// ConfidenceReasons counts decisions by what their band rested on;
	// ColdStartEscalations counts the insufficient_confidence escalations
	// made with no outcome history yet for their key.
	ConfidenceReasons    map[string]int    `json:"confidence_reasons"`
	ColdStartEscalations int               `json:"cold_start_escalations"`
	Hotspots             []HotspotResponse `json:"hotspots"`
}

// DecisionsSummary returns whole-trail aggregates for the Decisions banner and
// Home footer — server-side, so the numbers cover every decision, not just the
// pages the client happened to load. Route: GET /api/decisions/summary.
func (h *Handler) DecisionsSummary(w http.ResponseWriter, r *http.Request) {
	resp, err := h.DecisionsSummaryReport(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("decisions summary failed")
		errs.WriteHTTPError(w, errs.Internal("failed to summarize decisions"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, resp)
}

// DecisionsSummaryReport computes the whole-trail aggregates both transports
// return: GET /api/decisions/summary and the MCP get_decisions_summary tool.
func (h *Handler) DecisionsSummaryReport(ctx context.Context) (DecisionsSummaryResponse, error) {
	// The trail aggregate and the windowed hotspot count are independent
	// ClickHouse reads: run them concurrently. Either failing fails the call,
	// so a summary never shows an empty panel that was really a failed read.
	var (
		s        DecisionsSummary
		sErr     error
		hotspots []EscalationHotspot
		hErr     error
		wg       sync.WaitGroup
		logger   = log.FromContext(ctx)
	)
	wg.Go(func() {
		defer func() {
			if p := recover(); p != nil {
				logger.Error().Any("panic", p).Msg("decisions summary: trail aggregate panicked")
				sErr = fmt.Errorf("trail aggregate panicked: %v", p)
			}
		}()
		s, sErr = h.decisions.DecisionsSummary(ctx)
	})
	wg.Go(func() {
		defer func() {
			if p := recover(); p != nil {
				logger.Error().Any("panic", p).Msg("decisions summary: escalation hotspots panicked")
				hErr = fmt.Errorf("escalation hotspots panicked: %v", p)
			}
		}()
		// Changes of footing among the logged escalations in the hotspot
		// window (selectEscalationHotspots): consecutive rows on the same
		// evidence and conclusion count once, so the rows logged once per
		// sweep before Decide deduplicated repeats never inflate a count.
		hotspots, hErr = h.decisions.EscalationHotspots(ctx)
	})
	wg.Wait()
	if sErr != nil {
		return DecisionsSummaryResponse{}, fmt.Errorf("DecisionsSummaryReport: %w", sErr)
	}
	if hErr != nil {
		return DecisionsSummaryResponse{}, fmt.Errorf("DecisionsSummaryReport: %w", hErr)
	}

	// Resolve the (<=5) hotspot findings to titles/resources, same best-effort
	// contract as the list path.
	events := make([]AuditEvent, len(hotspots))
	for i, hs := range hotspots {
		events[i] = AuditEvent{TargetID: hs.TargetID}
	}
	targets := h.resolve(ctx, events)

	resp := DecisionsSummaryResponse{
		Total: s.Total, Observed: s.Observed,
		Escalated: s.Escalated, Parked: s.Parked, QuickWins: s.QuickWins,
		SuppressedByVerdict: s.SuppressedByVerdict,
		UniqueResources:     s.UniqueResources,
		ActionClasses:       s.ActionClasses, ConfidenceBands: s.ConfidenceBands,
		EscalationReasons:    s.EscalationReasons,
		ConfidenceReasons:    s.ConfidenceReasons,
		ColdStartEscalations: s.ColdStartEscalations,
		Hotspots:             make([]HotspotResponse, len(hotspots)),
	}
	for i, hs := range hotspots {
		resp.Hotspots[i] = HotspotResponse{
			TargetID: hs.TargetID, TargetTitle: targets[hs.TargetID].Title,
			TargetResource: targets[hs.TargetID].ResourceID, Count: hs.Count, Latest: hs.Latest,
		}
	}
	return resp, nil
}

// resolve maps decision target ids to their findings via one batch read.
func (h *Handler) resolve(ctx context.Context, events []AuditEvent) map[string]finding.Finding {
	out := map[string]finding.Finding{}
	if h.findings == nil || len(events) == 0 {
		return out
	}
	ids := make([]string, 0, len(events))
	for _, e := range events {
		if e.TargetID != "" {
			ids = append(ids, e.TargetID)
		}
	}
	found, err := h.findings.ByIDs(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("decision target resolution failed")
		return out
	}
	for _, f := range found {
		out[f.ID] = f
	}
	return out
}

// remediation looks up the executor action that would carry out the
// decision's plan. Nothing for an observe plan (it changes nothing), an
// unresolved finding, or details that name no action class.
func (h *Handler) remediation(f finding.Finding, details string) *RemediationResponse {
	if h.guide == nil || f.ID == "" {
		return nil
	}
	d, err := ParseDecisionDetails(details)
	if err != nil || d.ActionClass == "" || d.ActionClass == string(ClassObserve) {
		return nil
	}
	g, ok := h.guide.Guide(f, d.ActionClass)
	if !ok {
		return nil
	}
	return &RemediationResponse{
		Action: g.Action, Change: g.Change, Destructive: g.Destructive,
		Reversible: g.Reversible, Rollback: g.Rollback, CLI: g.CLI,
	}
}

// planDigestOf is the digest of what a decision row shows (the plan, its
// blast radius and the conclusion: reasoncache.PlanDigest), rebuilt from the
// row's details as the cache entry's is. It is "" unless the decision awaits
// a person (parked or escalated), and for a row logged before the evidence
// existed, which cannot rebuild its binding: an approval from it then sends
// no digest and is refused, which fails safe.
func planDigestOf(findingID, details string) string {
	d, err := ParseDecisionDetails(details)
	if err != nil || findingID == "" || d.Evidence == "" || d.Outcome != OutcomeParked && d.Outcome != OutcomeEscalated {
		return ""
	}
	return reasoncache.PlanDigest([]reasoncache.PlanShown{{
		FindingID: findingID, Summary: d.Summary, BlastRadius: d.BlastRadius, BlastRadiusKnown: d.BlastRadiusKnown,
		BlastRadiusLowerBound: d.BlastRadiusLowerBound,
		Binding:               reasoncache.Binding(d.Evidence, string(d.Outcome), d.ActionClass, d.ConfidenceBand, d.SafetyBand, d.CoVeConcerns),
	}})
}

// decisionConfidenceReason reads a decision row's confidence reason. Details
// that do not parse are unknown, never a cold start.
func decisionConfidenceReason(details string) memory.ConfidenceReason {
	d, err := ParseDecisionDetails(details)
	if err != nil {
		return memory.ReasonUnknown
	}
	return d.ConfidenceReason()
}

// Cursor is the opaque keyset token: base64("unixnano|id").
func encodeCursor(ts time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(ts.UnixNano(), 10) + "|" + id))
}

func decodeCursor(token string) (time.Time, string, error) {
	if token == "" {
		return time.Time{}, "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return time.Time{}, "", err
	}
	parts := strings.SplitN(string(raw), "|", 2)
	if len(parts) != 2 {
		return time.Time{}, "", errs.InvalidInput("malformed cursor")
	}
	ns, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return time.Time{}, "", err
	}
	return time.Unix(0, ns), parts[1], nil
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
