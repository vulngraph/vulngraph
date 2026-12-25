package reasoncache

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
// its finding (at the latest at the 24h enrich backstop), run one at a time
// (respondWorkers = 1) behind a 500-deep queue guard (respondQueueMax); every
// entry would re-reason within maxCacheAge (7 days) anyway.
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
// v7: the decide prompt reads the dependents of a resource the graph does not
// hold as unknown (the resource is not in the graph yet), never "nothing
// routes to it (0 dependents)", and an owner routed through a weak repository
// link is not called the declaring repository's CODEOWNERS. A stored plan now
// records the version it was decided under (migration 00058), so a read shows
// an older one stale and queues it for a fresh decision rather than waiting
// for a Decide that a finding whose inputs never change never gets.
const LogicVersion = "v7"

// Fingerprint returns a stable hex sha256 over the canonical serialization of
// in, prefixed with LogicVersion so a version bump invalidates every existing
// entry (see LogicVersion's doc comment for the full invalidation story).
func Fingerprint(in FingerprintInput) string {
	var b strings.Builder
	b.WriteString(LogicVersion)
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

	extra := append(append([]string(nil), in.Extra...), in.SweepExtra...)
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
