package asset

import (
	"sort"
	"strconv"
)

// EdgeConfidenceRank orders the "confidence" property correlation rules stamp
// on an edge: high > medium > low > absent or unrecognised.
func EdgeConfidenceRank(e Edge) int {
	switch e.Properties["confidence"] {
	case OwnerConfidenceHigh:
		return 3
	case OwnerConfidenceMedium:
		return 2
	case OwnerConfidenceLow:
		return 1
	}
	return 0
}

// IsIdentifierMention reports whether e records only that a file names the
// resource (correlate's declared_identity_ownership harvest), not that the file
// declares it: a detection rule or a runbook quoting a role's ARN. correlate
// writes these as mentioned_in, a claim edge nothing loads, owns or walks; a
// defined_in row still carrying the marking was written before that, and
// lingers until the freshness window drops it. Either way it names no owner,
// is no fix location and is no path anything reaches along.
func IsIdentifierMention(e Edge) bool { return e.Properties["match"] == "identifier_mention" }

// sharedClaimKeys are the properties a correlation rule stamps on an edge when
// several repos hold the same claim, each carrying how many.
var sharedClaimKeys = []string{"ambiguous_repos", "referencing_repos", "declaring_repos"}

// StrongestEdge picks, among the edges linking one resource to its candidate
// peers (peer returns the far end's id; edges with none are skipped), the edge
// of highest confidence rank. Ties break on the peer id, so the pick never
// depends on storage order.
//
// candidates is how many distinct peers share that top rank, or the count the
// rule stamped on the picked edge when that is larger (the other claimants'
// edges may not have been read). 0 means no edge; more than 1 means the
// evidence names no single peer, and best is then only the first of equals.
func StrongestEdge(edges []Edge, peer func(Edge) string) (best Edge, candidates int) {
	cands := make([]Edge, 0, len(edges))
	for _, e := range edges {
		if peer(e) != "" {
			cands = append(cands, e)
		}
	}
	if len(cands) == 0 {
		return Edge{}, 0
	}
	sort.SliceStable(cands, func(i, j int) bool {
		ri, rj := EdgeConfidenceRank(cands[i]), EdgeConfidenceRank(cands[j])
		if ri != rj {
			return ri > rj
		}
		return peer(cands[i]) < peer(cands[j])
	})
	best = cands[0]
	top := map[string]bool{}
	for _, e := range cands {
		if EdgeConfidenceRank(e) == EdgeConfidenceRank(best) {
			top[peer(e)] = true
		}
	}
	candidates = len(top)
	for _, k := range sharedClaimKeys {
		if n, err := strconv.Atoi(best.Properties[k]); err == nil && n > candidates {
			candidates = n
		}
	}
	return best, candidates
}

// WeakLinkReason says in a few words why a rule graded a repo link below
// high, from the reason properties it stamped; "" when the edge carries none.
// Counts are rendered only when they are numbers, so the text is safe to show
// and to put in a prompt whatever wrote the edge.
func WeakLinkReason(e Edge) string {
	p := e.Properties
	count := func(key string) string {
		if n, err := strconv.Atoi(p[key]); err == nil {
			return strconv.Itoa(n)
		}
		return "several"
	}
	switch {
	case p["ambiguous_repos"] != "":
		return "name shared by " + count("ambiguous_repos") + " repos"
	case p["evidence"] == "name_only":
		return "name-only match"
	case IsIdentifierMention(e):
		return "identifier mentioned in a repo, not defined there"
	case p["declaring_repos"] != "":
		return "image declared by " + count("declaring_repos") + " repos"
	case p["matched_namespaces"] != "":
		return "manifest matches " + count("matched_namespaces") + " namespaces"
	case p["competing_repos"] != "":
		return "declared by " + count("competing_repos") + " repos"
	}
	return ""
}
