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
	// QueuePriority is how urgent the finding was when it was decided
	// (respond.QueuePriority), what the pending scan ranks by within an
	// action class. QueuePriorityKnown false (an entry written before it was
	// recorded) sorts ahead of every known priority, so the scan cap never
	// drops a decision whose urgency it has not read.
	QueuePriority      int
	QueuePriorityKnown bool
	// scanClassRank is the action class's place in the scan order, as the
	// store derives it (reasoning_cache.scan_class_rank).
	scanClassRank int
}

// ScanKey is a pending decision's place in the pending scan's order: its
// action class rank, its queue priority (UnknownQueuePriority when not
// known), when it was decided and its finding id. A key with no FindingID is
// the start of the scan.
type ScanKey struct {
	ClassRank int       `json:"r"`
	Priority  int       `json:"p"`
	DecidedAt time.Time `json:"d"`
	FindingID string    `json:"f"`
}

// UnknownQueuePriority is the sort value of an entry whose queue priority is
// not known: above every priority respond.QueuePriority gives, so such an
// entry is read first. ListPendingReasoning's COALESCE holds the same value.
const UnknownQueuePriority = 1_000_000

// MissingFindingQueuePriority is the queue priority the backfill records for a
// decision whose finding is no longer stored: below every priority
// respond.QueuePriority gives, so such a decision, which the queue drops
// anyway, is read last rather than first forever.
const MissingFindingQueuePriority = -1

// ScanKey is e's place in the pending scan's order.
func (e Entry) ScanKey() ScanKey {
	p := UnknownQueuePriority
	if e.QueuePriorityKnown {
		p = e.QueuePriority
	}
	return ScanKey{ClassRank: e.scanClassRank, Priority: p, DecidedAt: e.DecidedAt, FindingID: e.FindingID}
}

// PendingQuery is one window of the pending scan: at most Limit decisions
// awaiting a governor, after After (the zero key for the start), of
// ActionClass alone when it is set.
type PendingQuery struct {
	Limit       int
	ActionClass string
	After       ScanKey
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
