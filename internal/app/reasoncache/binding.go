package reasoncache

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
)

// Binding identifies a decision as a person sees it: the evidence it rests on
// (EvidenceFingerprint) and every conclusion reached on it (outcome, action
// class, confidence and safety bands, the CoVe guardrails that tripped). An
// emailed approval link is signed over it and a governor's verdict is stored
// with it (govern), so pods a rollout replaces void neither, while new
// evidence or a changed conclusion does. It is "" without evidence.
func Binding(evidence, outcome, actionClass, confidenceBand, safetyBand string, concerns []string) string {
	return bindingOf(evidence, outcome, actionClass, confidenceBand, safetyBand, ConcernDigest(concerns))
}

func bindingOf(evidence, outcome, actionClass, confidenceBand, safetyBand, concernDigest string) string {
	if evidence == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{
		"binding-v1", evidence, outcome, actionClass, confidenceBand, safetyBand, concernDigest,
	}, "\x1e")))
	return hex.EncodeToString(sum[:])
}

// LegacyBinding is the entry's Binding as it was computed before
// ConcernDigest keyed a concern by its lead (concernKinds): every concern by
// its text with the numbers taken out. A verdict stored, or an approval link
// signed, before that change carries it, and still holds while the decision
// is otherwise unchanged (govern's boundTo). It equals Binding for an entry
// with no keyed concern.
func (e Entry) LegacyBinding() string {
	if b := bindingOf(e.EvidenceFingerprint, e.Outcome, e.ActionClass, e.ConfidenceBand, e.SafetyBand, legacyConcernDigest(e.CoVeConcerns)); b != "" {
		return b
	}
	return e.Fingerprint
}

// Binding is the entry's decision Binding. An entry written before the
// evidence fingerprint existed is bound to its full Fingerprint, as approvals
// were then.
func (e Entry) Binding() string {
	if b := Binding(e.EvidenceFingerprint, e.Outcome, e.ActionClass, e.ConfidenceBand, e.SafetyBand, e.CoVeConcerns); b != "" {
		return b
	}
	return e.Fingerprint
}

// concernDigestNumber matches the volatile numeric fragments CoVe's concern
// strings embed (e.g. "weighted blast radius 10.4 ≥ 10.0", "68 reachable
// assets with enriched score 80"): the exact GUARDRAIL that tripped, not the
// exact number that tripped it, is the identity ConcernDigest compares.
var concernDigestNumber = regexp.MustCompile(`\d+(\.\d+)?`)

// NoDependentsConcern leads respond's concern that a rationale says nothing
// depends on the resource when the context does not support it. The lead
// names the guardrail; what follows says what the context read, in words
// that may be reworded, so ConcernDigest keys the concern by the lead alone
// and a rewording never moves a Binding (it would void a standing verdict
// and notify again).
const NoDependentsConcern = "rationale says nothing depends on the resource, but "

// legacyConcernDigest is ConcernDigest before concernKinds (LegacyBinding).
func legacyConcernDigest(concerns []string) string {
	if len(concerns) == 0 {
		return ""
	}
	normalized := make([]string, len(concerns))
	for i, c := range concerns {
		normalized[i] = concernDigestNumber.ReplaceAllString(c, "#")
	}
	sort.Strings(normalized)
	return strings.Join(normalized, "\x1f")
}

// concernKinds are the concern leads ConcernDigest keys a concern by.
var concernKinds = []string{NoDependentsConcern}

// concernKey is c as ConcernDigest compares it: its lead when it has one of
// concernKinds, else its text with the numbers taken out.
func concernKey(c string) string {
	for _, kind := range concernKinds {
		if strings.HasPrefix(c, kind) {
			return kind
		}
	}
	return concernDigestNumber.ReplaceAllString(c, "#")
}

// ConcernDigest is an order-independent identity for a CoVe concern set, used
// to tell "the same guardrails as last sweep" from "a guardrail just
// tripped". Sorted before joining: the checks build the slice independently
// and their order is not a contract, so an order flip must not read as a
// change.
//
// Numbers are stripped from each concern string first: the checks
// interpolate the exact score, blast radius and threshold that tripped them,
// and those wiggle sweep to sweep (score 81 -> 80, blast 68 -> 67) without
// the guardrail's identity changing. Hashing the raw prose made a same-band
// score drift look like a new decision, a duplicate audit row and a
// duplicate notification.
//
// Side effect stated plainly: \d+ also erases the numeric octets of an IP
// address, so the "action on an internet-facing asset (<ip>)" concern
// digests the same for every public IP. Defensible for the same reason: the
// guardrail's identity is "this action class trips the internet-facing
// check", not which address it saw this sweep.
func ConcernDigest(concerns []string) string {
	if len(concerns) == 0 {
		return ""
	}
	normalized := make([]string, len(concerns))
	for i, c := range concerns {
		normalized[i] = concernKey(c)
	}
	sort.Strings(normalized)
	return strings.Join(normalized, "\x1f")
}
