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
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// DecisionLister reads the agent decision trail. CHRepo implements it.
type DecisionLister interface {
	ListDecisions(ctx context.Context, cursorTS time.Time, cursorID string, limit int, filter DecisionFilter) ([]AuditEvent, error)
	DecisionsSummary(ctx context.Context) (DecisionsSummary, error)
	// EscalationHotspots is the audit-trail count of repeatedly escalated
	// findings: the fallback when the repeat counters are not wired or fail.
	EscalationHotspots(ctx context.Context) ([]EscalationHotspot, error)
}

// Findings resolves a decision's opaque target id to human-readable context.
// finding.Service implements it.
type Findings interface {
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// RepeatHotspots reads the repeat counters on the reasoning cache. It takes
// precedence over the audit-trail COUNT for the escalation-hotspot panel: a
// byte-identical repeat skips the audit write, so a COUNT over audit_events
// cannot see repeats, while this counter is incremented on exactly that skip
// path. Optional: without it the handler falls back to the trail count, which
// misses repeats.
//
// No concrete type in this tree returns []RepeatHotspot directly —
// reasoncache.Service.TopEscalatedRepeats returns []reasoncache.Entry, and
// this interface deliberately doesn't name that type (respond's seams never
// carry another package's types). Wire it with RepeatHotspotsFunc.
type RepeatHotspots interface {
	TopEscalatedRepeats(ctx context.Context, limit int) ([]RepeatHotspot, error)
}

// RepeatHotspotsFunc adapts a plain closure to RepeatHotspots: the caller
// (cmd/graph) converts reasoncache.Entry to RepeatHotspot itself, so this
// package never imports reasoncache.
type RepeatHotspotsFunc func(ctx context.Context, limit int) ([]RepeatHotspot, error)

func (f RepeatHotspotsFunc) TopEscalatedRepeats(ctx context.Context, limit int) ([]RepeatHotspot, error) {
	return f(ctx, limit)
}

// RepeatHotspot is one repeatedly-escalated finding, from the reasoning cache.
type RepeatHotspot struct {
	FindingID string
	Count     int
	Latest    time.Time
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
	repeats   RepeatHotspots
	guide     RemediationGuide
}

func NewHandler(d DecisionLister, f Findings) *Handler { return &Handler{decisions: d, findings: f} }

// WithRepeatHotspots wires the reasoning-cache repeat counters as the source of
// the escalation-hotspot panel. Optional dependency, set at construction.
func (h *Handler) WithRepeatHotspots(r RepeatHotspots) *Handler { h.repeats = r; return h }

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
// GET /api/decisions?cursor&limit&outcome&action_class.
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
	filter := DecisionFilter{Outcome: q.Get("outcome"), ActionClass: q.Get("action_class")}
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
		}
	}
	if len(events) == limit {
		last := events[len(events)-1]
		page.NextCursor = encodeCursor(last.TS, last.ID)
	}
	return page, nil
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
	// The trail aggregate and the repeat counters are independent reads (one
	// ClickHouse, one Postgres): run them concurrently.
	var (
		s       DecisionsSummary
		sErr    error
		live    []RepeatHotspot
		liveErr = errors.New("repeat counters not wired")
		wg      sync.WaitGroup
		logger  = log.FromContext(ctx)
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
	if h.repeats != nil {
		wg.Go(func() {
			defer func() {
				if p := recover(); p != nil {
					logger.Error().Any("panic", p).Msg("decisions summary: repeat counters panicked")
					liveErr = fmt.Errorf("repeat counters panicked: %v", p)
				}
			}()
			live, liveErr = h.repeats.TopEscalatedRepeats(ctx, hotspotLimit)
		})
	}
	wg.Wait()
	if sErr != nil {
		return DecisionsSummaryResponse{}, fmt.Errorf("DecisionsSummaryReport: %w", sErr)
	}

	// Hotspots come from the reasoning cache's repeat counters when wired: the
	// trail-derived count only sees decisions that were actually audited, but
	// a byte-identical repeat is never re-audited, so that count freezes and
	// slowly becomes historical trivia, while the counter keeps measuring the
	// live "escalating over and over" signal. Best-effort: on a failure fall
	// back to the trail-derived list rather than dropping the panel. The trail
	// count is read only then: it scans the whole decision trail.
	var hotspots []EscalationHotspot
	if liveErr == nil {
		hotspots = make([]EscalationHotspot, 0, len(live))
		for _, l := range live {
			// A count of 1 is not a hotspot — it has never repeated.
			if l.Count < 2 {
				continue
			}
			hotspots = append(hotspots, EscalationHotspot{
				TargetID: l.FindingID, Count: l.Count, Latest: l.Latest,
			})
		}
	} else {
		if h.repeats != nil {
			logger.Warn().Err(liveErr).Msg("repeat hotspots unavailable; falling back to the audit-trail count")
		}
		trail, err := h.decisions.EscalationHotspots(ctx)
		if err != nil {
			return DecisionsSummaryResponse{}, fmt.Errorf("DecisionsSummaryReport: %w", err)
		}
		hotspots = trail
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
