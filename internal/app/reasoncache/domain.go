// Package reasoncache stores, per finding, the context fingerprint and plan from
// the last LLM reasoning pass. respond.Decide reuses the cached plan
// and skips the LLM when the fingerprint is unchanged, so the periodic enrich
// sweep stops re-reasoning identical findings every cycle. The plan is held as
// primitive fields (not respond.Plan) so the dependency stays one-way:
// respond -> reasoncache.
//
// Fingerprint carries a LogicVersion prefix (fingerprint.go) so a change to
// respond's reasoning semantics can force recomputation instead of serving a
// stale plan forever — see that constant's doc comment for the version
// scheme, and Service.InvalidateAll for the purge path a version bump needs
// to actually reach every finding, not just the ones a later Decide happens
// to re-enqueue.
package reasoncache

import (
	"errors"
	"time"
)

// Entry is one finding's last decision snapshot keyed by its context fingerprint.
// It holds the whole 7-step layered trace respond.Decide produced — the plan plus the
// confidence (decaying memory), blast radius, and CoVe concerns — so the
// finding-detail view can render the full reason -> confidence -> gate -> verify
// pipeline from one read.
type Entry struct {
	FindingID   string
	Fingerprint string
	// ContextFingerprint is Fingerprint without the blast-radius membership
	// (see ContextFingerprint). Empty for an entry written before it existed.
	ContextFingerprint string
	// EvidenceFingerprint identifies the evidence the decision rests on (see
	// EvidenceFingerprint). Empty for an entry written before it existed,
	// which matches no evidence.
	EvidenceFingerprint string
	// ReuseFingerprint is what a plan may be reused on when only member ids
	// churned (see ReuseFingerprint). Empty for an entry written before it
	// existed, which matches nothing.
	ReuseFingerprint string
	ActionClass      string
	Summary          string
	Rationale        string
	Outcome          string
	// Confidence trace (step 4 — decaying memory).
	ConfidenceBand  string
	ConfidenceScore float64 // decayed weighted success rate, 0..1
	EffectiveN      float64 // decay-weighted evidence amount
	SampleCount     int     // raw outcomes considered
	// BlastRadius is the action's reach (step 1).
	BlastRadius int
	// BlastRadiusKnown pairs with BlastRadius: false means the walk that
	// produced it failed, so BlastRadius is left at its zero value and must
	// render as "unmeasured", not a measured "0 reachable assets".
	BlastRadiusKnown bool
	// BlastRadiusLowerBound, meaningful only with BlastRadiusKnown, says
	// BlastRadius is a floor (respond.Decision.BlastRadiusLowerBound).
	BlastRadiusLowerBound bool
	// CoVeConcerns are the chain-of-verification guardrail concerns (step 6).
	CoVeConcerns []string
	// SafetyBand rates how likely applying the plan is to break something —
	// safe|caution|risky (respond/impact.go). The queue treats empty as
	// unknown.
	SafetyBand string
	DecidedAt  time.Time
	// EscalationReason mirrors respond.Decision.EscalationReason —
	// stored so the entry alone (as read by findingctx / govern) explains why
	// an escalated decision escalated without recomputing it.
	EscalationReason string
	// LogicVersion is the reasoning LogicVersion the plan was decided under:
	// "" for an entry written before it was recorded. Upsert records the
	// current one when it is left empty.
	LogicVersion string
}

// Stale reports an entry decided under an older reasoning LogicVersion, or
// under one nobody recorded. Its plan may say what the current logic forbids
// (a role "not privileged" whose tier is unknown), so it is never served as
// the current rationale, and it is re-decided.
func (e Entry) Stale() bool { return e.LogicVersion != LogicVersion }

// StalePlan is a finding whose cached plan is stale (Entry.Stale). Pending:
// its decision awaits a governor, whose card cannot be approved until it is
// decided again.
type StalePlan struct {
	FindingID string
	Pending   bool
}

var ErrNotFound = errors.New("reasoncache: not found")
