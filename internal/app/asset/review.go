package asset

import "strconv"

// ReviewState is a tri-state read of a repo's review rule. Unknown is what a
// read that failed, or never ran, says: it is never folded into false, because
// "no review required" opens the code-fix pull request gate no further than
// unknown does, and a stale or guessed true would open it.
type ReviewState string

const (
	ReviewRequired    ReviewState = "true"
	ReviewNotRequired ReviewState = "false"
	ReviewUnknown     ReviewState = "unknown"
)

// The github_repo metadata keys of the default branch's review rule, stamped
// by the GitHub collector (ADR 107). They are written together for every
// non-archived repo with a default branch, "unknown" when the rule could not
// be read, and are omitted only for a repo with nothing to protect.
const (
	MetaReviewRequired      = "review_required"
	MetaReviewCount         = "review_count"
	MetaCodeownerReview     = "codeowner_review"
	MetaReviewSource        = "review_source"
	MetaReviewAdminEnforced = "review_admin_enforced"
	MetaReviewDismissStale  = "review_dismisses_stale"
)

// Where a review requirement came from.
const (
	ReviewSourceBranchProtection = "branch_protection"
	ReviewSourceRuleset          = "ruleset"
	ReviewSourceBoth             = "both"
	ReviewSourceNone             = "none"
)

// ReviewRequirement is whether a repo's default branch requires an approving
// review by people before a pull request can merge, as the collector observed it.
type ReviewRequirement struct {
	State ReviewState
	// Count is the approving reviews required, the largest any rule asks for.
	Count int
	// CodeOwner: a code owner's review is required, by any rule.
	CodeOwner bool
	Source    string
	// AdminEnforced: the classic rule applies to administrators too. Unknown
	// when no classic rule exists: ruleset bypass actors are not read.
	AdminEnforced  ReviewState
	DismissesStale bool
}

// UnknownReview is the requirement of a repo whose rule could not be read.
func UnknownReview() ReviewRequirement {
	return ReviewRequirement{State: ReviewUnknown, AdminEnforced: ReviewUnknown}
}

// Metadata is the requirement as repo metadata. An unknown one writes only
// the state: a count or a source beside it would read as a measurement.
func (r ReviewRequirement) Metadata() map[string]string {
	if r.State != ReviewRequired && r.State != ReviewNotRequired {
		return map[string]string{MetaReviewRequired: string(ReviewUnknown)}
	}
	return map[string]string{
		MetaReviewRequired:      string(r.State),
		MetaReviewCount:         strconv.Itoa(r.Count),
		MetaCodeownerReview:     strconv.FormatBool(r.CodeOwner),
		MetaReviewSource:        r.Source,
		MetaReviewAdminEnforced: string(r.AdminEnforced),
		MetaReviewDismissStale:  strconv.FormatBool(r.DismissesStale),
	}
}

// ReviewFromMetadata reads the requirement a repo asset carries. Anything
// absent, unparseable or inconsistent (a required rule with a count below
// one) is unknown.
func ReviewFromMetadata(m map[string]string) ReviewRequirement {
	state := ReviewState(m[MetaReviewRequired])
	if state != ReviewRequired && state != ReviewNotRequired {
		return UnknownReview()
	}
	count, err := strconv.Atoi(m[MetaReviewCount])
	if err != nil || count < 0 || (state == ReviewRequired && count < 1) {
		return UnknownReview()
	}
	codeowner, err := strconv.ParseBool(m[MetaCodeownerReview])
	if err != nil {
		return UnknownReview()
	}
	admin := ReviewState(m[MetaReviewAdminEnforced])
	if admin != ReviewRequired && admin != ReviewNotRequired {
		admin = ReviewUnknown
	}
	stale, _ := strconv.ParseBool(m[MetaReviewDismissStale])
	return ReviewRequirement{
		State: state, Count: count, CodeOwner: codeowner, Source: m[MetaReviewSource],
		AdminEnforced: admin, DismissesStale: stale,
	}
}
