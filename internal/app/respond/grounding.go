package respond

// grounding.go — post-reasoning check that the plan's rationale is grounded in
// the context the model was actually shown. The reasoner's rationale is free
// text; nothing stops it citing an asset that isn't in the ContextPack. A
// hallucinated identifier in an audited decision a person may approve
// is a trust hole, so any cited infrastructure ID the model was never given
// escalates to human review via CoVe (fail-closed).
//
// Deliberately high-precision, not high-recall: only tokens matching well-known
// cloud resource-ID shapes (AWS `i-…`/`sg-…`/… and ARNs) are examined, and a
// token is a concern only when it appears nowhere in what the prompt exposed.
// A grounding check that cries wolf gets ignored — under-flagging is preferred
// to false positives on legitimate decisions.

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// assetIDRe matches unambiguous cloud resource identifiers — AWS type-prefixed
// IDs (i-, sg-, vol-, subnet-, vpc-, …) and ARNs. These shapes never occur in
// ordinary rationale prose, so a match is a real citation, not a false hit.
var assetIDRe = regexp.MustCompile(
	`\b(?:i|sg|vol|subnet|vpc|eni|ami|rtb|acl|igw|nat|snap|pcx|dopt|vgw|eipalloc)-[0-9a-f]{8,17}\b` +
		`|arn:[a-z0-9-]*:[a-z0-9-]+:[a-z0-9-]*:[0-9]*:[^\s"']+`)

// groundingConcerns returns one concern per infrastructure ID cited in the
// plan's summary/rationale that does not appear anywhere the prompt exposed it.
// Empty when every cited ID is grounded (the common case).
func groundingConcerns(plan Plan, pack ContextPack) []string {
	corpus := groundingCorpus(pack)
	seen := map[string]bool{}
	var concerns []string
	text := plan.Summary + "\n" + plan.Rationale
	for _, cited := range assetIDRe.FindAllString(text, -1) {
		if seen[cited] || strings.Contains(corpus, cited) {
			continue
		}
		seen[cited] = true
		concerns = append(concerns, fmt.Sprintf(
			"rationale cites %q, which is absent from the context the reasoner was given — possible hallucination", cited))
	}
	return append(concerns, unmeasuredClaims(text, pack)...)
}

// zeroBlastClaim matches prose that states a blast radius was measured empty:
// "a measured zero blast radius", "zero blast radius", "blast radius of 0",
// "blast radius is empty".
var zeroBlastClaim = regexp.MustCompile(`(?i)\b(?:measured\s+(?:a\s+)?(?:zero|empty|0)|zero|empty|0[- ]asset)\s+blast[- ]radius\b|\bblast[- ]radius\s+(?:of|is|=|was)\s+(?:zero|empty|0)\b`)

// containedClaim matches prose that calls an asset's blast radius small: "the
// blast radius is limited", "damage potential is limited", "limited reach",
// "reaches nothing". A plain "minimal impact" is about the change a plan
// makes, not what the asset reaches, so it is not one.
var containedClaim = regexp.MustCompile(`(?i)\b(?:blast[- ]radius|reach|damage\s+potential)\s+(?:is|was|remains|stays)\s+(?:limited|contained|minimal|small|low)\b|\b(?:limited|contained|minimal|small|low)\s+(?:blast[- ]radius|reach|damage\s+potential)\b|\breaches\s+(?:nothing|no other asset)\b`)

// unprivilegedClaim matches prose that states an identity holds no privilege.
var unprivilegedClaim = regexp.MustCompile(`(?i)\b(?:not|non|un|isn't|is not)[- ]?privileged\b|\bno (?:elevated |special )?privileges?\b|\blow[- ]privilege\b`)

// noDependentsClaim matches prose that states nothing relies on the resource:
// "nothing depends on it", "nobody uses it", "no dependents", "zero
// consumers", "no other workload depends on it", "no services route to it",
// "it is unused".
var noDependentsClaim = regexp.MustCompile(`(?i)` +
	`\b(?:nothing|no\s+one|nobody)\s+(?:else\s+)?(?:depends\s+on|relies\s+on|routes\s+to|uses)\b` +
	`|\b(?:no|zero|0)\s+(?:known\s+|other\s+|inbound\s+)?(?:dependen(?:ts|cies)|consumers?|callers?|clients?)\b` +
	`|\bno\s+(?:other\s+)?(?:assets?|resources?|services?|workloads?|consumers?|clients?|callers?)\s+(?:depends?|rel(?:y|ies)|routes?)\s+(?:on|to)\b` +
	`|\b(?:is|it's|appears|seems|looks|being)\s+unused\b|^\s*unused\b`)

// claimSentence splits a rationale into the sentences and clauses a claim is
// read within.
var claimSentence = regexp.MustCompile(`[.!?;:\n]+`)

// clauseBreak ends the clause a hedge or an unmeasured phrase can govern: a
// comma, or a causal connective. "It cannot disrupt anything because nothing
// depends on it" states the claim as its reason; nothing before "because"
// hedges it.
var clauseBreak = regexp.MustCompile(`(?i),|\b(?:since|because|as|so|given|therefore|thus|hence)\b`)

// verifyVerb makes a claim it governs a thing to check: "verify nothing
// depends on it".
var verifyVerb = regexp.MustCompile(`(?i)\b(?:confirm|verify|check|ensure|make\s+sure|validate|ask)\b`)

// modalHedge makes a claim it governs a possibility: "it may have no
// dependents", "check whether it has no dependents".
var modalHedge = regexp.MustCompile(`(?i)\b(?:whether|if|unless|assuming|may|might|could)\b`)

// hedgeReach is how many words before the claim a hedge governs it. Further
// back it governs something else: "this may be deleted now, as nothing
// depends on it", "confirm the change window and delete the bucket which has
// no dependents".
const hedgeReach = 3

// complementTail is a claim introduced as a complement clause: "… and that
// nothing relies on the listener". A verify verb earlier in the same clause
// governs it ("confirm with the owner that the exposure is intentional and
// that nothing relies on the listener").
var complementTail = regexp.MustCompile(`(?i)\b(?:that|whether|if)\s*$`)

// dependentsUnmeasured is a clause that says the dependents were not
// measured: "whether anything depends on it could not be read", "its
// dependents were not measured". An unmeasured phrase about anything else
// ("the owner is unknown", "the dependency graph is unknown, but …" in an
// earlier clause) does not qualify the claim.
var dependentsUnmeasured = regexp.MustCompile(`(?i)\b(?:dependen\w*|depends|relies|reliance|relying|in\s+use)\b[^.;:]{0,60}?\b(?:unknown|unmeasured|unclear|uncertain|not\s+(?:been\s+)?(?:fully\s+)?(?:measured|read|known|determined)|could\s+not\s+(?:be\s+)?(?:fully\s+)?(?:read|measured|determined))\b` +
	`|\b(?:unknown|unmeasured|unclear|uncertain)\s+(?:\w+\s+){0,2}(?:dependen\w*|reliance)\b`)

// claimNegatedAfter is a claim the words after it deny: "so no dependents is
// not established".
var claimNegatedAfter = regexp.MustCompile(`(?i)^\s*(?:is|are|was|were)\s+not\s+(?:established|known|confirmed|certain|measured)\b`)

// assertsNoDependents reports a sentence that STATES nothing depends on the
// resource. An instruction to verify it, a possibility the hedge governs, or
// a clause that says the dependents were not measured is no such claim: a
// rationale advising "confirm that nothing relies on the HTTP listener"
// beside dependents it called unreadable raised a false concern.
func assertsNoDependents(text string) bool {
	for _, s := range claimSentence.Split(text, -1) {
		for _, loc := range noDependentsClaim.FindAllStringIndex(s, -1) {
			before, after := lastClause(s[:loc[0]]), s[loc[1]:]
			if hedged(before) || claimNegatedAfter.MatchString(after) {
				continue
			}
			// The claim itself names dependents; only the rest of its
			// clause, and what follows it, can say they were not measured.
			if dependentsUnmeasured.MatchString(before + " … " + after) {
				continue
			}
			return true
		}
	}
	return false
}

// lastClause is the clause the words before a claim end in.
func lastClause(before string) string {
	if breaks := clauseBreak.FindAllStringIndex(before, -1); len(breaks) > 0 {
		return before[breaks[len(breaks)-1][1]:]
	}
	return before
}

// hedged reports whether the words before a claim, in its own clause, make it
// a thing to check or a possibility: a hedge within hedgeReach words of it,
// or a verify verb whose complement the claim is.
func hedged(clause string) bool {
	words := strings.Fields(clause)
	near := strings.Join(words[max(0, len(words)-hedgeReach):], " ")
	if modalHedge.MatchString(near) || verifyVerb.MatchString(near) {
		return true
	}
	return complementTail.MatchString(clause) && verifyVerb.MatchString(clause)
}

// unmeasuredClaims returns a concern for each claim the rationale makes about
// a signal the context left unmeasured: a zero blast radius beside an
// unmeasured walk, a small or contained one beside a walk that is only a floor
// (an AWS identity's unmodelled grants), nothing depending on a resource whose
// dependents are unknown or only a floor, and an identity called unprivileged
// without the standard tier that would say so.
func unmeasuredClaims(text string, pack ContextPack) []string {
	var concerns []string
	if !pack.Blast.Known && zeroBlastClaim.MatchString(text) {
		concerns = append(concerns, "rationale describes the blast radius as zero or empty, but it was not measured")
	}
	if pack.Blast.Known && pack.Blast.LowerBound != "" && (zeroBlastClaim.MatchString(text) || containedClaim.MatchString(text)) {
		concerns = append(concerns, "rationale describes the blast radius as small or contained, but it is only a floor: "+pack.Blast.LowerBound)
	}
	if measuredNoDependents := pack.Impact.DependentsKnown && !pack.Impact.DependentsLowerBound && pack.Impact.Dependents == 0; !measuredNoDependents && assertsNoDependents(text) {
		concerns = append(concerns, "rationale says nothing depends on the resource, but its dependents were not measured as zero: "+dependentsState(pack.Impact))
	}
	if pack.PrivilegeTier != "" && pack.PrivilegeTier != "standard" && unprivilegedClaim.MatchString(text) {
		concerns = append(concerns, "rationale calls the identity unprivileged, but its privilege tier is "+pack.PrivilegeTier)
	}
	return concerns
}

// dependentsState says what the context measured about dependents, for a
// concern that contradicts it.
func dependentsState(imp ImpactAssessment) string {
	switch {
	case !imp.DependentsKnown && imp.DependentsUnknownReason != "":
		return "unknown (" + imp.DependentsUnknownReason + ")"
	case !imp.DependentsKnown:
		return "unknown"
	case imp.DependentsLowerBound:
		return fmt.Sprintf("at least %d", imp.Dependents)
	}
	return fmt.Sprintf("%d", imp.Dependents)
}

// generatedPodNameRe matches a Kubernetes pod name a controller generated: a
// ReplicaSet's "<name>-<template hash>-<suffix>" or a DaemonSet's or Job's
// "<name>-<suffix>", the suffixes drawn from the alphabet Kubernetes uses
// for generated names (no vowels, no 0, 1 or 3). A rollout replaces these.
// A suffix of digits alone is left out (citesAbsentMember): it is how a CVE
// id or a date reads.
var generatedPodNameRe = regexp.MustCompile(`\b[a-z0-9]+(?:-[a-z0-9]+)*?(?:-[bcdfghjklmnpqrstvwxz2456789]{6,10})?-([bcdfghjklmnpqrstvwxz2456789]{5})\b`)

// citesAbsentMember reports a plan whose text names an asset the pack does
// not hold: a cloud resource id or ARN (assetIDRe), or a generated pod name.
// A plan reused on unchanged evidence while member ids churned (planFor,
// reuseEvidence) must not name a pod a rollout replaced. It errs toward
// true, which only costs a fresh reasoning.
func citesAbsentMember(plan Plan, pack ContextPack) bool {
	corpus := groundingCorpus(pack) + pack.Finding.Title + "\n" + pack.Finding.Description
	for _, p := range pack.Peers {
		corpus += "\n" + p.CheckID + "\n" + p.Title
	}
	text := plan.Summary + "\n" + plan.Rationale
	for _, cited := range assetIDRe.FindAllString(text, -1) {
		if !strings.Contains(corpus, cited) {
			return true
		}
	}
	for _, m := range generatedPodNameRe.FindAllStringSubmatch(text, -1) {
		if strings.IndexFunc(m[1], unicode.IsLetter) >= 0 && !strings.Contains(corpus, m[0]) {
			return true
		}
	}
	return false
}

// groundingCorpus concatenates every identifier the pack surfaces to the prompt
// (buildPrompt in package reason renders exactly these), so a substring check
// treats any ID the model could plausibly have seen as grounded. Generous by
// design: it is safer to miss a hallucination than to flag a real citation.
func groundingCorpus(pack ContextPack) string {
	var b strings.Builder
	write := func(ss ...string) {
		for _, s := range ss {
			if s != "" {
				b.WriteString(s)
				b.WriteByte('\n')
			}
		}
	}
	write(pack.Finding.ResourceID, pack.Provenance.SourceRepo, pack.Provenance.AccountID)
	if pack.CVE != nil {
		write(pack.CVE.CVEID)
	}
	for _, a := range pack.Blast.TopReachable {
		write(a.ID, a.Name)
	}
	write(pack.Blast.CanAssume...)
	if pack.Identity != nil {
		write(pack.Identity.ExecutesAsID)
		write(pack.Identity.AttachedRoleIDs...)
		write(pack.Identity.FederatedRepoIDs...)
	}
	if pack.SupplyChain != nil {
		write(pack.SupplyChain.RepoIDs...)
		for _, w := range pack.SupplyChain.Workloads {
			write(w.ID)
		}
	}
	return b.String()
}
