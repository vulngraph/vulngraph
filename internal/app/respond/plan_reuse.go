package respond

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// plan_reuse.go decides whether a plan cached on unchanged evidence can stand
// for the pack in hand (planFor, reuseEvidence). The evidence fingerprint
// keeps members by kind and count bucket, so the pack may hold other members
// than the plan was reasoned over: a plan that names one the pack no longer
// holds, or states a count the pack no longer has, is reasoned again. Both
// checks err toward "reason again", which only costs an LLM call.

// planStands reports whether a plan cached on unchanged evidence can be
// reused for pack.
func planStands(plan Plan, pack ContextPack) bool {
	return !citesAbsentMember(plan, pack) && !claimsOtherCount(plan, pack)
}

// generatedPodNameRe matches a Kubernetes pod name a controller generated: a
// ReplicaSet's "<name>-<template hash>-<suffix>" or a DaemonSet's or Job's
// "<name>-<suffix>", the suffixes drawn from the alphabet Kubernetes uses
// for generated names (no vowels, no 0, 1 or 3). A rollout replaces these.
// A suffix of digits alone is left out (citesAbsentMember): it is how a CVE
// id or a date reads.
var generatedPodNameRe = regexp.MustCompile(`\b[a-z0-9]+(?:-[a-z0-9]+)*?(?:-[bcdfghjklmnpqrstvwxz2456789]{6,10})?-([bcdfghjklmnpqrstvwxz2456789]{5})\b`)

// readableNameRe matches a name-like token: letters, digits and . _ -
// inside, as resource names ("payments-db-2", "orders_v2") are written.
var readableNameRe = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]`)

// citesAbsentMember reports a plan whose text names an asset the pack does
// not hold: a cloud resource id or ARN (assetIDRe), a generated pod name, or
// a readable name (a token of six or more characters with a digit or an
// underscore in it, which prose words do not have). A name is held when it
// is a whole token of something the pack shows the reasoner, never a
// substring of one: "web-1" is not held because "web-12" is.
func citesAbsentMember(plan Plan, pack ContextPack) bool {
	held := heldTokens(pack)
	text := plan.Summary + "\n" + plan.Rationale
	for _, cited := range assetIDRe.FindAllString(text, -1) {
		if !held[strings.TrimRight(cited, ".,;:)")] {
			return true
		}
	}
	for _, m := range generatedPodNameRe.FindAllStringSubmatch(text, -1) {
		if strings.IndexFunc(m[1], unicode.IsLetter) >= 0 && !held[m[0]] {
			return true
		}
	}
	for _, name := range readableNameRe.FindAllString(text, -1) {
		if readableName(name) && !held[name] {
			return true
		}
	}
	return false
}

// readableName reports a token that reads as a name rather than a word or a
// number: six or more characters, a digit or an underscore in it, and a
// letter (a date or a version of digits alone is no name).
func readableName(tok string) bool {
	return len(tok) >= 6 && strings.ContainsAny(tok, "0123456789_") && strings.IndexFunc(tok, unicode.IsLetter) >= 0
}

// heldTokens is every whole token of what the pack shows the reasoner, and
// every piece of one split at the separators an identifier carries ("/",
// ":", "@", "="), so a pod named "ns/name" holds "name" and a purl holds its
// package and version.
func heldTokens(pack ContextPack) map[string]bool {
	var b strings.Builder
	b.WriteString(groundingCorpus(pack))
	write := func(ss ...string) {
		for _, s := range ss {
			b.WriteString(s)
			b.WriteByte('\n')
		}
	}
	f := pack.Finding
	write(f.Title, f.Description, f.CheckID, f.ResourceType, pack.Provenance.Owner, pack.Provenance.Environment)
	if pack.CVE != nil {
		write(pack.CVE.FixedPackage, pack.CVE.FixedVersion)
	}
	for _, p := range pack.Peers {
		write(p.CheckID, p.Title)
	}
	write(pack.Impact.FixLocation.Repo)
	held := map[string]bool{}
	tokens := strings.FieldsFunc(b.String(), func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("\"'`,;()[]{}<>", r)
	})
	for _, tok := range tokens {
		held[strings.TrimRight(tok, ".:")] = true
		for _, piece := range strings.FieldsFunc(tok, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-", r)
		}) {
			held[strings.TrimRight(piece, ".")] = true
		}
	}
	return held
}

// blastCountClaimRe matches a stated blast radius: "reaches 12", "a blast
// radius of at least 12", "12 reachable assets".
var blastCountClaimRe = regexp.MustCompile(`(?i)\b(?:blast[- ]radius\s+(?:of|is)|reach(?:es|ing)?)\s+(?:at\s+least\s+|only\s+)?(\d+)\b|\b(\d+)\s+(?:other\s+)?(?:reachable\s+)?(?:assets?|resources?)\b`)

// memberCountClaimRe matches a stated count of the members the pack lists:
// "4 workloads", "3 hosts", "2 dependents".
var memberCountClaimRe = regexp.MustCompile(`(?i)\b(\d+)\s+(?:running\s+)?(?:workloads?|hosts?|instances?|pods?|tasks?|dependents?)\b`)

// claimsOtherCount reports a plan that states a count the pack does not
// have: a blast radius other than the measured one (any, when it was not
// measured), or a number of workloads, hosts or dependents that is none of
// the pack's.
func claimsOtherCount(plan Plan, pack ContextPack) bool {
	text := plan.Summary + "\n" + plan.Rationale
	for _, m := range blastCountClaimRe.FindAllStringSubmatch(text, -1) {
		n, _ := strconv.Atoi(m[1] + m[2])
		if !pack.Blast.Known || n != pack.Blast.Count {
			return true
		}
	}
	counts := map[int]bool{pack.Blast.Count: pack.Blast.Known}
	if pack.Impact.DependentsKnown {
		counts[pack.Impact.Dependents] = true
	}
	if sc := pack.SupplyChain; sc != nil {
		counts[len(sc.Workloads)], counts[sc.Running] = true, true
	}
	for _, m := range memberCountClaimRe.FindAllStringSubmatch(text, -1) {
		if n, _ := strconv.Atoi(m[1]); !counts[n] {
			return true
		}
	}
	return false
}
