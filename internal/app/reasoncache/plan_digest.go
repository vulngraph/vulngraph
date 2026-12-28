package reasoncache

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
)

// PlanShown is what a person is shown of one decision before approving it:
// its finding, the plan summary, the blast radius beside it, and the decision
// itself (Binding: the evidence with the outcome, the confidence and safety
// bands and the CoVe guardrails).
type PlanShown struct {
	FindingID             string
	Summary               string
	BlastRadius           int
	BlastRadiusKnown      bool
	BlastRadiusLowerBound bool
	Binding               string
}

// Shown is the entry as the queue and an approval email show it.
func (e Entry) Shown() PlanShown {
	return PlanShown{FindingID: e.FindingID, Summary: e.Summary, BlastRadius: e.BlastRadius,
		BlastRadiusKnown: e.BlastRadiusKnown, BlastRadiusLowerBound: e.BlastRadiusLowerBound, Binding: e.Binding()}
}

// LegacyShown is Shown with the LegacyBinding: what an approval email sent
// before ConcernDigest keyed concerns by their lead showed.
func (e Entry) LegacyShown() PlanShown {
	s := e.Shown()
	s.Binding = e.LegacyBinding()
	return s
}

// PlanDigest identifies exactly what a set of decisions showed, order-
// independent: the plan text, the blast radius and whether it is a floor, and
// the conclusion (Binding). An approval (an emailed link, a queue verdict)
// carries the digest of what its approver read, and is refused when the
// decisions now show anything else (ADR 087: a person approves the plan they
// saw). The plan is reasoned again on every changed fingerprint, so its text
// can change while its evidence and conclusion do not; and a policy change or
// a confidence drop can change the conclusion under the same text. The
// summary is compared as MaterialText: a change of case or whitespace is not
// a different plan, any other change is.
func PlanDigest(shown []PlanShown) string {
	if len(shown) == 0 {
		return ""
	}
	parts := make([]string, len(shown))
	for i, s := range shown {
		parts[i] = strings.Join([]string{s.FindingID, MaterialText(s.Summary), strconv.Itoa(s.BlastRadius),
			strconv.FormatBool(s.BlastRadiusKnown), strconv.FormatBool(s.BlastRadiusLowerBound), s.Binding}, "\x1f")
	}
	slices.Sort(parts)
	sum := sha256.Sum256([]byte("plan-v2\x1e" + strings.Join(parts, "\x1e")))
	return hex.EncodeToString(sum[:])
}

// MaterialText is a plan summary as compared for a material change: only
// case and whitespace are not material. Punctuation is kept: app-admin and
// app_admin, s3:Get* and s3:Get, < and > name different things.
func MaterialText(summary string) string {
	return strings.Join(strings.Fields(strings.ToLower(summary)), " ")
}
