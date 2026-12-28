// Package findingctx assembles the full per-finding detail: the connected-graph
// context (finding + blast radius + peers + exposure + provenance, reused from
// respond) plus the reasoning decision and the score-factor breakdown. It is a
// read-only composition over other domains' services (no repo of its own —
// precedent: compliance), and is the single source for both the finding-detail
// UI and the MCP get_finding_context tool.
package findingctx

import (
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
)

// FindingContext is the assembled detail for one finding. It embeds respond's
// ContextPack (Finding, Blast, Peers, Exposure, Provenance) and layers the
// reasoning decision and the per-source score factors on top.
type FindingContext struct {
	respond.ContextPack
	Reasoning *Reasoning // nil unless ReasoningStatus is ReasoningReasoned
	// ReasoningKnown is true only when a decision exists and Reasoning holds
	// it. ReasoningStatus says why it is false: not yet reasoned, or unread.
	ReasoningKnown  bool
	ReasoningStatus string
	// Factors is the per-source score breakdown — the "why" behind the score.
	// ContextPack.FactorsKnown is false when the read failed: empty Factors is
	// then not "no breakdown".
	Factors []enrich.Factor
	// FactorsAsOf is when Factors was recorded (zero when never enriched).
	// A factor detail is a snapshot from then, while Narrative and the rest of
	// the context are read live, so the two can differ.
	FactorsAsOf time.Time
	// ScoreLogic is which enrichment logic version the stored score, band and
	// must-fix class were computed under, and whether that is older than the
	// deployed one (a logic re-score pass has not reached the finding yet).
	// ScoreLogicKnown is false when it could not be read (or no reader is
	// wired): the zero value is then not "current".
	ScoreLogic      enrichcache.ScoreLogic
	ScoreLogicKnown bool
	// Narrative is a deterministic plain-English risk story built from the graph
	// signals (exposure, blast, identity, supply-chain) — the readable "why this
	// matters (or doesn't)" rendered above the reasoning trace and returned by the
	// MCP get_finding_context tool. See narrative.go.
	Narrative string
	// Suppression is the finding's suppression standing; SuppressionKnown is
	// false when it could not be read (or no reader is wired), in which case
	// Suppression is the zero value and must not be read as "not suppressed".
	Suppression      suppress.State
	SuppressionKnown bool
	// Notes are the finding's unexpired notes, context only: they never change
	// the score, the decision or the suppression above. NotesKnown is false
	// when they could not be read (or no reader is wired), in which case Notes
	// is nil and must not be read as "no notes".
	Notes      []note.View
	NotesKnown bool
	// CodeLinks pair a live finding with the IaC finding of the same check
	// in the repository whose Terraform owns its resource, and the reverse.
	// CodeLinksKnown is false when they could not be read; nil is then not
	// "no link".
	CodeLinks      []CodeLink
	CodeLinksKnown bool
	// Supersession is where this finding went after its resource was re-keyed,
	// and what it replaced (supersede). SupersessionKnown is false when it
	// could not be read (or no reader is wired): empty is then not "none".
	Supersession      supersede.Links
	SupersessionKnown bool
	// OwnerLink is the repository a codeowners or iac owner was routed
	// through (ownerLink); nil when none, or when it could not be read.
	OwnerLink *OwnerLink
	// Installs is where a package or container image finding's resource is
	// installed, nil for any other finding and when the read failed
	// (InstallsKnown false: unread, never "installed nowhere"). Not served:
	// Where says what it holds, and the locations endpoint serves it whole.
	Installs      *asset.Locations `json:"-"`
	InstallsKnown bool             `json:"-"`
	// RunnerExposure is the graded internet exposure of each workload
	// Installs lists as running an image finding's image, by workload id.
	// RunnerExposureKnown is false when it was not read (not an image, no
	// installs) or the read failed: unread, never "not exposed".
	RunnerExposure      map[string]asset.ExposureAssessment `json:"-"`
	RunnerExposureKnown bool                                `json:"-"`
	// Where is the plain-words summary the finding page leads with: what is
	// affected, where it is, whether it runs, what it reaches and where it
	// came from (where.go). Built from the fields above; no read of its own.
	Where Where
}

// WhereState is the answer one Where line gives.
type WhereState string

const (
	WhereYes     WhereState = "yes"
	WhereNo      WhereState = "no"
	WhereUnknown WhereState = "unknown"
	// WherePossible is a "possibly": the configuration allows it, but no
	// evidence confirms it.
	WherePossible WhereState = "possible"
	// WhereKnown is a descriptive line that was read (what, where, owner).
	WhereKnown WhereState = "known"
	// WhereNotApplicable is a question the finding's kind cannot have an
	// answer to, such as whether an IAM policy is running.
	WhereNotApplicable WhereState = "not_applicable"
)

// Where kinds: which evidence the summary is built from.
const (
	WhereKindPackage = "package"
	WhereKindImage   = "container_image"
	WhereKindCloud   = "cloud"
	WhereKindIaC     = "iac"
	WhereKindGitHub  = "github"
	WhereKindSecret  = "secret"
	// WhereKindCode is a code-scanning alert: a flaw in a repository's source.
	WhereKindCode = "code"
)

// Where answers, in plain words, what a finding is about and where it is.
// Every line has a state and a text; a line whose data is missing is
// WhereUnknown with the reason in its text, never blank.
type Where struct {
	Kind        string
	What        WhereLine
	Location    WhereLine
	Running     WhereLine
	Exposure    WhereLine
	Blast       WhereLine
	Origin      WhereLine
	Owner       WhereLine
	Environment WhereLine
	Fix         WhereLine
}

// WhereLine is one answer of the summary and the pages it points at.
type WhereLine struct {
	State WhereState
	Text  string
	Links []WhereLink
}

// WhereLink points at an asset or a finding page.
type WhereLink struct {
	Label string
	Kind  string // WhereLinkAsset or WhereLinkFinding
	ID    string
}

const (
	WhereLinkAsset   = "asset"
	WhereLinkFinding = "finding"
)

// Reasoning is the cached 7-step layered decision for a finding:
// the plan (reason), the confidence from decaying memory, the blast radius, the
// CoVe guardrail concerns, and the resolved outcome — the full
// reason -> confidence -> gate -> verify trace, surfaced for the detail view.
type Reasoning struct {
	ActionClass string
	Summary     string
	Rationale   string
	Outcome     string
	// Confidence (step 4 — decaying memory).
	ConfidenceBand  string
	ConfidenceScore float64
	EffectiveN      float64
	SampleCount     int
	// BlastRadius is the action's reach (step 1).
	BlastRadius int
	// BlastRadiusKnown pairs with BlastRadius: false means the decision's
	// walk failed and BlastRadius is left at its zero value — render
	// "unmeasured", never a measured "0 reachable assets".
	BlastRadiusKnown bool
	// BlastRadiusUnmeasuredReason says why a recorded zero was withdrawn
	// against the live walk (reconcileBlast); empty otherwise.
	BlastRadiusUnmeasuredReason string
	// BlastRadiusLowerBoundReason says a known recorded radius is a floor:
	// the live walk of the same resource is one (reconcileBlast).
	BlastRadiusLowerBoundReason string
	// CoVeConcerns are the chain-of-verification guardrail concerns (step 6).
	CoVeConcerns []string
	// SafetyBand rates how likely applying the plan is to break something —
	// safe|caution|risky (respond/impact.go). Empty when not yet reasoned.
	SafetyBand string
	DecidedAt  time.Time
	// Stale says the plan was decided under an older reasoning logic version
	// (LogicVersion; "" when none was recorded) than the current one
	// (CurrentLogicVersion). Its Summary and Rationale are then withheld, never
	// served as the live rationale beside evidence that may contradict them:
	// they are kept in StaleSummary and StaleRationale, under StaleReason.
	// Requeued says a fresh decision was queued by this read;
	// NotRequeuedReason, beside a stale plan that was not, says why.
	NotRequeuedReason   string
	Stale               bool
	LogicVersion        string
	CurrentLogicVersion string
	StaleReason         string
	StaleSummary        string
	StaleRationale      string
	Requeued            bool
}

// ReasoningStatus values: why a finding context does or does not carry a
// decision. A KEV finding the reasoner has not reached yet is
// not_yet_reasoned, never a known answer with nothing in it.
const (
	ReasoningReasoned = "reasoned"         // a decision exists and is shown
	ReasoningNotYet   = "not_yet_reasoned" // no decision has been made for it
	ReasoningUnread   = "unread"           // the decision could not be read
)
