package reasoncache

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/bits"
	"slices"
	"sort"
	"strings"
)

// FingerprintInput is the set of facts about a finding and its connected graph
// context that, if any change, warrant re-reasoning. Hash these and nothing
// volatile (timestamps, edge order, raw counts, within-band score wiggle).
type FingerprintInput struct {
	FindingID string
	CheckID   string
	Type      string
	// ScoreBand (the bucket), NOT the raw score: the enrich score has a
	// time-decaying component (decaying-memory, blast count) that wiggles between
	// sweeps without changing the decision. Hashing the exact score would
	// re-reason every sweep; the band only changes on a real escalation.
	ScoreBand      string
	KnownExploited bool

	// Blast-radius membership: the set of asset IDs reachable from the finding's
	// resource. Order-independent (sorted). When the walk was truncated we hash a
	// stable sentinel instead of the partial set, which would otherwise flap as
	// the node budget cuts at different points each sweep.
	BlastAssetIDs  []string
	BlastTruncated bool
	SeedID         string

	// Extra carries the rest of the reasoning context (exposure flags, peer
	// signatures, provenance, impact — see respond's fingerprintExtra) so a
	// change in the context the LLM reasons over re-reasons.
	Extra []string
	// SweepExtra are the Extra parts a correlation outage alone can change
	// (respond's fingerprintParts): what the blast walk decides, and an
	// exposure tier unknown only because no fresh exposure sweep stands
	// behind the edges. Fingerprint hashes them with Extra, as one sorted
	// list; ContextFingerprint leaves them out.
	SweepExtra []string
	// Members are the Extra parts that name individual members by id (the
	// supply-chain workloads running a package): pods and tasks are replaced
	// on every rollout, so their ids churn while nothing about the finding
	// changed. Fingerprint and ContextFingerprint hash them with Extra, so
	// the plan is still reasoned again; EvidenceFingerprint keeps only their
	// kinds (MemberKinds).
	Members []string
	// PlanInputs are what the prompt states that a decision is drawn from but
	// is not evidence of its own: the must-fix class enrichment derived from
	// the evidence the other parts already carry. Fingerprint and
	// ContextFingerprint hash them, so a class change reasons the plan again;
	// EvidenceFingerprint leaves them out, so adding one is no new footing
	// for every standing decision.
	PlanInputs []string
	// ShownNames are the names of the members the prompt lists by name
	// (respond's top reachable assets, pods and tasks left out). Only
	// ReuseFingerprint hashes them: a plan that may name "payments-db" is not
	// reused once "orders-db" took its place, though both are the same kind
	// of evidence. Fingerprint already hashes every member's id, and which
	// members are listed follows their risk scores, so hashing them there
	// would only re-reason on a score that moved.
	ShownNames []string

	// BlastKinds and MemberKinds describe the blast-radius members (the seed
	// excluded) and the Members without their ids, one entry per member: its
	// type and what makes it matter (its environment, whether it is public),
	// such as "rds_instance env=prod public=possible". Only
	// EvidenceFingerprint reads them; the ids already cover them in
	// Fingerprint.
	BlastKinds  []string
	MemberKinds []string
}

// LogicVersion identifies the CURRENT reasoning-cache fingerprint scheme — the
// set of facts in FingerprintInput that respond.Decide treats as
// answer-relevant, and (implicitly) the reasoning logic that consumes them: the
// prompt/plan schema and the gate inputs the LLM sees. It prefixes every
// fingerprint (see Fingerprint below), so bumping it changes EVERY entry's
// fingerprint at once: respond.planFor compares the freshly computed
// fingerprint against reasoncache.Entry.Fingerprint byte-for-byte (service.go /
// respond/service.go), so a changed prefix alone guarantees a miss for every
// row written under the old version, and a miss re-runs the LLM. That is the
// primary invalidation path here — lazy, on the next read — and it needs no
// extra machinery to be sufficient for it, unlike enrichcache.LogicVersion:
//
//   - enrichcache keeps a SEPARATE version-independent ContextFingerprint so a
//     miss caused only by a version bump (inputs unchanged) can be told apart
//     from a miss caused by a real input change — because enrichcache's job on
//     a version-only miss is to decide whether to also cascade a re-Decide into
//     respond (this package), and re-triggering the LLM for every unaffected
//     finding just because the *upstream* scorer's version ticked would be a
//     wasteful storm.
//   - reasoncache has no such downstream to protect: the action a fingerprint
//     miss takes IS re-running the LLM, in this same package's caller
//     (respond.Decide). There is nothing further downstream to shield from a
//     cascade, so the extra split hash is deliberately not carried over here.
//
// The lazy path alone still leaves a gap enrichcache also has: respond.Decide
// is only enqueued from the enrich sweep for already-enriched, above-threshold
// findings (jobs.enqueueDecide) — a finding whose asset never changes is never
// re-enqueued, so its cached plan can outlive several LogicVersion bumps with
// no natural read to invalidate it on. Service.InvalidateAll (service.go) is
// the bounded, explicit purge that closes that gap: wiping the cache after a
// bump forces every finding through a fresh Decide the next time it is
// enqueued, without needing to tell which stored rows are stale by inspecting
// their (opaque, fully-hashed) fingerprint — enrichcache solves the equivalent
// problem with a separately persisted LastFullPassVersion watermark plus a
// dedicated sweep worker (jobs.ReenrichWorker); reasoncache does not have one,
// because driving that sweep means iterating the finding corpus and
// re-enqueuing decide jobs, which belongs in internal/jobs (outside this
// package) — InvalidateAll is the primitive such a job would call.
//
// Bump this whenever respond's REASONING semantics change — the prompt, the
// plan schema, or the gate inputs the LLM is shown — not on unrelated
// refactors, and say in the commit why the standing corpus's cached plans are
// now stale.
//
// v2: the decide prompt shows an unmeasured blast radius as unmeasured, not 0
// (#299); names the privesc peer flag privesc_peer_finding, saying that false
// is not "unprivileged"; and shows a package on a modeled internet path as
// reachable rather than exposure unknown. Plans cached under v1 were reasoned
// over "blast_radius 0, known" and re-reason on their next Decide. The cost is
// bounded: one LLM call per cached entry, only when Decide is next enqueued for
// its finding (at the latest at the 24h enrich backstop), queued
// behind a 500-deep guard (respondQueueMax) and paid for out of the llmusage
// budget, so respond concurrency (GRAPH_RESPOND_WORKERS) changes only how fast
// the re-reasoning drains; every entry would re-reason within maxCacheAge
// (7 days) anyway.
//
// v3: the decide prompt states an identity's CIEM privilege tier, or that it
// is unknown, and no longer lists "privileged" among the exposure flags, so an
// ungraded role is never reasoned "not privileged"; and an account root user's
// blast radius and dependents read unmeasured rather than 0. Plans cached
// under v2 could say "the graph shows the role is not privileged" or cite a
// measured zero blast radius for a package; they re-reason on their next
// Decide, at the same bounded cost as v2.
//
// v4: the decide prompt frames an IaC finding as declared in code, never
// observed exposure; its Provenance line names the owner enrichment resolved
// (with its source and confidence) where it said owner=unknown; and the system
// prompt tells the model to describe evidence in plain words, never quoting
// field names or restating the notes that define them. Plans cached under v3
// could call a declared attribute confirmed exposure, an owned finding
// unowned, or parrot "false there does not prove"; they re-reason on their
// next Decide, at the same bounded cost as v2.
//
// v5: the decide prompt says a blast radius that is a floor (an AWS
// identity's unmodelled grants) is never limited damage, and shows a
// reachable container image's score as unknown rather than 0 (its findings
// sit on its packages). Plans cached under v4 could call a floor-of-0 role's
// damage limited, or rank a reachable image with KEV packages as clean; they
// re-reason on their next Decide, at the same bounded cost as v2.
//
// v6: the decide prompt counts a security group's members as its dependents,
// says "at least N" for a type whose dependents are only partly modelled, and
// states dependents unknown for a type no dependent edge models, where it said
// "0 dependents". Plans cached under v5 could call tightening a world-open
// group with a running instance behind it safe; they re-reason on their next
// Decide, at the same bounded cost as v2.
//
// v7: the decide prompt reads the dependents of a resource the graph does not
// hold as unknown (the resource is not in the graph yet), never "nothing
// routes to it (0 dependents)". A stored plan now records the version it was
// decided under (migration 00058), so a read shows an older one stale and
// queues it for a fresh decision rather than waiting for a Decide that a
// finding whose inputs never change never gets.
//
// v8: v6 and v7 were cut on separate branches; v8 holds both, so a plan
// cached under either re-reasons on its next Decide.
//
// v9: the decide prompt reads the blast radius of a leaked secret, an IaC
// declaration or a non-CI code finding as unmeasured
// (finding.RepoBlastNotItsOwn), where it was the repository's CI graph. Plans
// cached under v8 could cite "build workflows reach N assets" as the
// finding's own reach; a read shows them stale and queues them again.
//
// v10: the decide prompt states the finding's must-fix class and reason, and
// a leaked secret's validity, so an inactive key is planned as "confirm
// revoked, then purge from history" rather than called a live credential.
// Plans cached under v9 could contradict the class shown beside them; a read
// shows them stale and queues them again. The bump is global because the
// prompt changed for every finding with a must-fix class, which is every
// enriched finding: ADR 116's per-field versions name enrichment outputs
// (must_fix, score, routing, ...), none of which this changes, and a reasoned
// plan is versioned only here. The evidence fingerprint does not move, so a
// plan that reaches the same conclusion is no new decision.
const LogicVersion = "v10"

// Fingerprint returns a stable hex sha256 over the canonical serialization of
// in, prefixed with LogicVersion so a version bump invalidates every existing
// entry (see LogicVersion's doc comment for the full invalidation story).
func Fingerprint(in FingerprintInput) string {
	return fingerprint(LogicVersion, in)
}

func fingerprint(prefix string, in FingerprintInput) string {
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteByte('\n')
	b.WriteString(in.FindingID)
	b.WriteByte('\n')
	b.WriteString(in.CheckID)
	b.WriteByte('\n')
	b.WriteString(in.Type)
	b.WriteByte('\n')
	fmt.Fprintf(&b, "%s\n%t\n", in.ScoreBand, in.KnownExploited)

	if in.BlastTruncated {
		b.WriteString("blast:truncated:")
		b.WriteString(in.SeedID)
		b.WriteByte('\n')
	} else {
		ids := append([]string(nil), in.BlastAssetIDs...)
		sort.Strings(ids)
		for _, id := range ids {
			b.WriteString("a:")
			b.WriteString(id)
			b.WriteByte('\n')
		}
	}

	extra := slices.Concat(in.Extra, in.SweepExtra, in.Members, in.PlanInputs)
	sort.Strings(extra)
	for _, e := range extra {
		b.WriteString("x:")
		b.WriteString(e)
		b.WriteByte('\n')
	}

	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// ContextFingerprint is Fingerprint over everything but the blast-radius
// membership and the parts an outage alone can change (SweepExtra).
// respond.Decide compares it when no correlation sweep is current: the walk
// then returns its seed alone and an edgeless resource's exposure reads
// unknown, so the full fingerprint changes though nothing about the finding
// did, and a plan whose context fingerprint still matches is reused rather
// than reasoned again. Anything else that changed (band, KEV, check, an
// exposure edge drawn or gone, and the rest of Extra) changes this one too.
func ContextFingerprint(in FingerprintInput) string {
	in.BlastAssetIDs, in.BlastTruncated, in.SweepExtra = nil, false, nil
	return Fingerprint(in)
}

// evidenceVersion prefixes EvidenceFingerprint. It is not LogicVersion: a
// reasoning-logic bump changes the full fingerprint, so every plan is
// reasoned again, but it changes no evidence, so a plan that reaches the same
// conclusion under it is no new decision. Bump it when the set of facts it
// covers changes.
const evidenceVersion = "evidence-v3"

// EvidenceFingerprint identifies the evidence a decision rests on: what
// respond.Decide compares to tell a new decision from a repeat
// (sameEvidence), and what an approval is bound to (Binding). It is
// Fingerprint without the ids that churn while the finding does not (a
// rollout replaces the pods and tasks the walk reaches and the workloads
// running a package) and without the PlanInputs: the blast members and the
// Members are kept as how many of each kind there are, to within a doubling,
// so a replaced or rescaled pod is the same evidence while a new kind of
// member (a production database, a public load balancer) or a widened reach
// is not. Everything else, including the sweep parts (a walk turning
// unknown, a new execution principal), still changes it.
func EvidenceFingerprint(in FingerprintInput) string {
	in.PlanInputs = nil
	return fingerprint(evidenceVersion, byKind(in))
}

// reuseVersion prefixes ReuseFingerprint.
const reuseVersion = "reuse-v1"

// ReuseFingerprint is what respond.planFor may reuse a plan decided under the
// current LogicVersion on when only member ids churned: EvidenceFingerprint
// with the PlanInputs and the ShownNames kept, so a must-fix class change,
// which the prompt states, or a named member swapped for another of its kind
// reasons the plan again.
func ReuseFingerprint(in FingerprintInput) string {
	in = byKind(in)
	in.PlanInputs = slices.Concat(in.PlanInputs, in.ShownNames)
	return fingerprint(reuseVersion, in)
}

// byKind is in with its members kept only as kind counts (EvidenceFingerprint).
func byKind(in FingerprintInput) FingerprintInput {
	extra := slices.Clone(in.Extra)
	if !in.BlastTruncated {
		extra = append(extra, kindCounts("blast", in.BlastKinds)...)
	}
	in.Extra = append(extra, kindCounts("member", in.MemberKinds)...)
	in.BlastAssetIDs, in.Members, in.BlastKinds, in.MemberKinds = nil, nil, nil, nil
	return in
}

// kindCounts is one part per distinct kind with its count to within a
// doubling ("blast:k8s_pod env=prod<2^3"), and "<label>:none" when there are
// no members, so an empty radius is not one with members of no kind.
func kindCounts(label string, kinds []string) []string {
	if len(kinds) == 0 {
		return []string{label + ":none"}
	}
	counts := map[string]int{}
	for _, k := range kinds {
		counts[k]++
	}
	out := make([]string, 0, len(counts))
	for k, n := range counts {
		out = append(out, fmt.Sprintf("%s:%s<2^%d", label, k, bits.Len(uint(n))))
	}
	return out
}
