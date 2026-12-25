// Package respond turns a finding into a gated remediation proposal: it reasons
// about the finding (LLM), scores confidence from human verdicts (decaying
// memory), computes blast radius (asset graph), and runs the policy gate
// (internal/policy) to decide whether to park the proposal for a human's approval
// or escalate it. It never executes anything: a remediation runs only after a
// human approves it (ADR 087). Every new or changed decision is audited; an
// identical repeat increments a repeat counter instead.
package respond

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/memory"
)

// ActionClass is the kind of remediation an action performs — the axis the
// policy gate keys on.
type ActionClass string

const (
	ClassObserve   ActionClass = "observe"
	ClassRemediate ActionClass = "remediate"
	ClassModify    ActionClass = "modify"
	ClassIsolate   ActionClass = "isolate"
	ClassDestroy   ActionClass = "destroy"
)

// Plan is the reasoner's proposed response to a finding.
type Plan struct {
	ActionClass ActionClass
	Summary     string
	Rationale   string
}

// Outcome is what the decision resolved to.
type Outcome string

const (
	// OutcomeObserved is a read-only observe plan: nothing to change, so
	// nothing to approve and nothing executed.
	OutcomeObserved  Outcome = "observed"
	OutcomeParked    Outcome = "parked_for_approval"
	OutcomeEscalated Outcome = "escalated"
	// OutcomeSuppressedByVerdict is terminal: the finding's (check_id,
	// action_class) pattern already carries a governor DENIED verdict (see
	// internal/app/govern.PatternVerdict), so re-escalating the same question
	// for every new finding of the pattern would be pure noise. Excluded from
	// ListPendingReasoning's parked_for_approval/escalated filter, and never
	// notified or fed into memory: the human's ruling is recorded once, in
	// pattern_verdicts, not per finding.
	OutcomeSuppressedByVerdict Outcome = "suppressed_by_verdict"
)

// AwaitingHuman reports whether a decision with this outcome is asking a
// person for a verdict.
func (o Outcome) AwaitingHuman() bool {
	return o == OutcomeParked || o == OutcomeEscalated
}

// Notifiable reports whether a decision is worth sending to the decision
// notifiers. An observe plan normally is not ("nothing to do"), but one a
// guardrail escalated (an urgent finding the model called observe-only) is
// precisely what a person must see, wherever they look.
func (d Decision) Notifiable() bool {
	return d.Plan.ActionClass != ClassObserve || d.Outcome.AwaitingHuman()
}

// DecisionDetails is the part of a decision's audit details other code reads:
// the plan's action class, the outcome and the confidence it was decided at.
type DecisionDetails struct {
	ActionClass    string  `json:"action_class"`
	Outcome        Outcome `json:"outcome"`
	ConfidenceBand string  `json:"confidence_band"`
	// SampleCount is nil when the row does not carry it, which leaves its
	// confidence reason unknown rather than a cold start.
	SampleCount *int `json:"sample_count"`
	// Summary and the blast radius are what the trail shows of the plan; an
	// approval from the trail sends their digest (DecisionResponse.PlanDigest).
	Summary               string `json:"summary"`
	BlastRadius           int    `json:"blast_radius"`
	BlastRadiusKnown      bool   `json:"blast_radius_known"`
	BlastRadiusLowerBound bool   `json:"blast_radius_lower_bound"`
	// Evidence and the rest of the conclusion rebuild the decision's binding
	// (reasoncache.Binding), which the plan digest covers.
	Evidence     string   `json:"evidence"`
	SafetyBand   string   `json:"safety_band"`
	CoVeConcerns []string `json:"cove_concerns"`
}

// ParseDecisionDetails reads a decision audit row's details JSON.
func ParseDecisionDetails(details string) (DecisionDetails, error) {
	var d DecisionDetails
	if err := json.Unmarshal([]byte(details), &d); err != nil {
		return DecisionDetails{}, fmt.Errorf("ParseDecisionDetails: %w", err)
	}
	return d, nil
}

// Decision is the full record of how a finding was handled.
type Decision struct {
	FindingID       string
	Plan            Plan
	ConfidenceBand  string
	ConfidenceScore float64
	EffectiveN      float64
	SampleCount     int
	BlastRadius     int
	// BlastRadiusKnown pairs with BlastRadius: false means the walk that
	// produced it failed (or nothing walked at all), so BlastRadius is left at
	// its zero value and must be displayed as "unmeasured", never as a
	// measured "0 reachable assets" — the display-layer half of the same
	// known-ness discipline blastRadiusFor applies wherever the radius goes.
	BlastRadiusKnown bool
	// BlastRadiusLowerBound, meaningful only with BlastRadiusKnown, says the
	// count is a floor: the walk held an AWS IAM role or user whose data-plane
	// and out-of-inventory assume grants are not modelled, or stopped at its
	// node budget, so every renderer says "at least N".
	BlastRadiusLowerBound bool
	// BlastRadiusLowerBoundReason says which of those made it a floor, both
	// when both did (graphschema.BlastFloorReason); "" when it is none.
	BlastRadiusLowerBoundReason string
	// CoVeConcerns are the chain-of-verification guardrail concerns. A
	// non-empty list forced the outcome to escalation regardless of the gate.
	CoVeConcerns []string
	// PlanNotes are informational annotations attached to the plan that do NOT
	// affect the outcome — unlike CoVeConcerns, a non-empty PlanNotes never
	// forces escalation. Used for triage context, e.g. noting that a
	// remediate/modify plan targets a resource type with no wired executor
	// action.
	PlanNotes []string
	// EscalationReason explains WHY a decision escalated or was suppressed.
	// For Outcome == OutcomeEscalated: "policy_blocked" when the gate itself
	// escalated a destroy/isolate action, "verification_concern" when CoVe
	// forced escalation, otherwise "insufficient_confidence". For
	// Outcome == OutcomeSuppressedByVerdict it is always "pattern_denied".
	// Empty for any other outcome.
	EscalationReason string
	// SafetyBand rates how likely applying the plan is to break something —
	// safe|caution|risky (see impact.go). Advisory: surfaced for triage, not (yet)
	// a gate input.
	SafetyBand string
	// FixLocation is where the remediation should be applied (deploying repo, or
	// the cloud console when there is no IaC owner).
	FixLocation FixLocation
	Outcome     Outcome
	DecidedAt   time.Time
	// Fingerprint is the context fingerprint this decision was made under —
	// the same value the reasoning cache stores; a plan is reused only on it.
	Fingerprint string
	// Binding is the evidence and the conclusion (reasoncache.Binding): a
	// human approval (an email link) and a governor's verdict bind to it, so
	// they lapse when the evidence or the conclusion changes, not when a pod
	// is rescheduled.
	Binding string
	// Evidence is the evidence fingerprint the decision rests on
	// (reasoncache.EvidenceFingerprint), logged so the trail can tell a new
	// footing from a repeat (selectEscalationHotspots).
	Evidence string
}

// PatternVerdictMaxAge bounds how long a pattern verdict is trusted. A human
// ruling is evidence about the world AS IT WAS at the moment they made it;
// the estate changes underneath it, so the question gets re-asked
// periodically rather than never. A verdict older than this falls through to
// the normal gate path exactly as if none had ever been recorded.
const PatternVerdictMaxAge = 90 * 24 * time.Hour

// AuditEvent is the durable trail entry for a decision (and later, executions).
type AuditEvent struct {
	ID         string
	TS         time.Time
	Actor      string // "agent" for pipeline decisions
	Action     string // e.g. "decision"
	TargetType string
	TargetID   string
	Details    string // JSON
}

var ErrNotFound = errors.New("respond: not found")

// ErrInvalidCursor is a decision-trail cursor that is not one this server issued.
var ErrInvalidCursor = errors.New("respond: invalid cursor")

// ErrInvalidFilter is a decision filter value outside the accepted set.
var ErrInvalidFilter = errors.New("respond: invalid filter")

// ErrAlertOnly refuses to decide on an alert-only runtime sensor finding (ADR
// 103): nothing is proposed, parked or remediated from one.
var ErrAlertOnly = errors.New("respond: alert-only finding is never decided on")

// Remediation is how a proposed fix would be carried out, shown to the person
// deciding whether to approve it: the exact change, whether it needs a second
// admin, whether and how it can be undone, and the CLI that does the same by
// hand. respond never imports executor (layering); cmd/graph adapts
// executor.GuideFor into a RemediationGuide.
type Remediation struct {
	Action      string
	Change      string
	Destructive bool
	Reversible  bool
	Rollback    string
	CLI         string
}

// DecisionsSummary aggregates the WHOLE decision trail server-side, so the
// Decisions page banner reflects every decision rather than only the pages
// the client happened to load.
type DecisionsSummary struct {
	Total     int
	Observed  int // read-only observe decisions: nothing to approve
	Escalated int
	Parked    int
	// SuppressedByVerdict tallies OutcomeSuppressedByVerdict decisions — the
	// count a human already answered as a pattern, so the UI can say "N
	// questions a human already answered" instead of leaving them invisible.
	SuppressedByVerdict int
	QuickWins           int // safety_band=safe and action_class!=observe
	UniqueResources     int // distinct resources behind the targeted findings
	ActionClasses       map[string]int
	ConfidenceBands     map[string]int
	// ConfidenceReasons tallies what each decision's band rested on
	// (memory.ConfidenceReason): cold_start, thin_history, measured, or
	// unknown for a row that does not say.
	ConfidenceReasons map[string]int
	// ColdStartEscalations counts insufficient_confidence escalations made
	// with no outcome history at all for their key.
	ColdStartEscalations int
	// EscalationReasons tallies Decision.EscalationReason over the trail,
	// excluding empty (a row without a reason is not counted as any reason
	// rather than miscounted as one).
	EscalationReasons map[string]int
}

// ClassCount is one group of the decision trail by action class, confidence
// band, escalation reason and what the row says about its outcome history.
type ClassCount struct {
	ActionClass, ConfidenceBand, EscalationReason string
	// SamplesKnown is false for a row with no sample_count; AnySamples is
	// whether it counted at least one outcome.
	SamplesKnown, AnySamples bool
	N                        int
}

// Add tallies one group. Empty classes, bands and escalation reasons are not
// counted as any value; a row that does not say what its band rested on is
// counted as an unknown reason, never as a cold start.
func (s *DecisionsSummary) Add(c ClassCount) {
	if c.ActionClass != "" {
		s.ActionClasses[c.ActionClass] += c.N
	}
	if c.ConfidenceBand != "" {
		s.ConfidenceBands[c.ConfidenceBand] += c.N
	}
	if c.EscalationReason != "" {
		s.EscalationReasons[c.EscalationReason] += c.N
	}
	reason := memory.ReasonUnknown
	if c.SamplesKnown {
		reason = memory.ReasonFor(memory.Band(c.ConfidenceBand), c.AnySamples)
	}
	s.ConfidenceReasons[string(reason)] += c.N
	if reason == memory.ReasonColdStart && c.EscalationReason == EscalationInsufficientConfidence {
		s.ColdStartEscalations += c.N
	}
}

// DecisionGroup is one group of the decision trail by outcome, whether its
// safety band is safe, and everything ClassCount groups by: the one scan the
// summary's totals and tallies are all derived from.
type DecisionGroup struct {
	Outcome string
	Safe    bool
	ClassCount
}

// AddGroup tallies one group into the totals and, through Add, the tallies.
// A quick win is safe and not an observe, and was not suppressed by a
// verdict: a denied pattern can carry safety=safe (it is forwarded, not
// recomputed), and a human refused that action, so it is no quick win.
func (s *DecisionsSummary) AddGroup(g DecisionGroup) {
	s.Total += g.N
	switch Outcome(g.Outcome) {
	case OutcomeObserved:
		s.Observed += g.N
	case OutcomeEscalated:
		s.Escalated += g.N
	case OutcomeParked:
		s.Parked += g.N
	case OutcomeSuppressedByVerdict:
		s.SuppressedByVerdict += g.N
	}
	if g.Safe && g.ActionClass != string(ClassObserve) && Outcome(g.Outcome) != OutcomeSuppressedByVerdict {
		s.QuickWins += g.N
	}
	s.Add(g.ClassCount)
}

// ConfidenceReason is what a decision's band rested on, read from its audit
// details. Details that do not parse or carry no sample count are unknown.
func (d DecisionDetails) ConfidenceReason() memory.ConfidenceReason {
	if d.SampleCount == nil {
		return memory.ReasonUnknown
	}
	return memory.ReasonFor(memory.Band(d.ConfidenceBand), *d.SampleCount > 0)
}

// EscalationHotspot is a finding escalated repeatedly (>=3 times) — a signal
// that it needs a direct fix rather than another approval round.
type EscalationHotspot struct {
	TargetID string
	Count    int
	Latest   time.Time
}

// EscalationInsufficientConfidence is the escalation reason when the gate
// escalated for want of confidence.
const EscalationInsufficientConfidence = "insufficient_confidence"

// OutcomeNeedsAction and OutcomeSafeToFix are UI-derived filter values for
// ListDecisions' outcome param — not raw Outcome values written to the audit
// trail, but computed groupings over them. They live here, next to the real
// Outcome consts, so the handler's accepted-value set and the repo's
// predicate mapping both read off one definition.
const (
	OutcomeNeedsAction = "needs_action"
	OutcomeSafeToFix   = "safe_to_fix"
)

// ValidOutcomeFilters are every value GET /api/decisions accepts for its
// outcome query param: the real outcomes plus the two derived groupings above.
// An unrecognized value must 400, not silently match zero rows.
var ValidOutcomeFilters = map[string]bool{
	string(OutcomeObserved):            true,
	string(OutcomeParked):              true,
	string(OutcomeEscalated):           true,
	string(OutcomeSuppressedByVerdict): true,
	OutcomeNeedsAction:                 true,
	OutcomeSafeToFix:                   true,
}

// ValidActionClassFilters are every value GET /api/decisions accepts for its
// action_class query param.
var ValidActionClassFilters = map[string]bool{
	string(ClassObserve):   true,
	string(ClassRemediate): true,
	string(ClassModify):    true,
	string(ClassIsolate):   true,
	string(ClassDestroy):   true,
}

// DecisionFilter narrows ListDecisions to a subset of the decision trail.
// Zero value (both fields empty) means unfiltered.
type DecisionFilter struct {
	// Outcome is one of ValidOutcomeFilters' keys, or "" for no filter.
	Outcome string
	// ActionClass is one of ValidActionClassFilters' keys, or "" for no filter.
	ActionClass string
	// TargetID is the target (a finding id) every decision must have, or ""
	// for no filter.
	TargetID string
}
