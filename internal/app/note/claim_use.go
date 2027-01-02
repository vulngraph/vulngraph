package note

import (
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// CheckFreshWithin is how recent the latest recheck of an asset or account claim must be
// for the claim to be answered from. The job runs hourly; a few missed runs
// make the claim "verify first", never silently current.
const CheckFreshWithin = 3 * time.Hour

// maxCheckSkew is how far in the future a check's timestamp may be before it is
// distrusted: a clock that ran ahead must not keep a claim current.
const maxCheckSkew = 5 * time.Minute

// Anchor check states: what the latest recheck found when it compared the
// declared value with the graph's evidence.
const (
	CheckFresh        = "fresh"        // the evidence agrees with the declared value
	CheckContradicted = "contradicted" // the evidence is readable and names something else
	CheckMissing      = "missing"      // the asset is gone from inventory
	CheckUnobserved   = "unobserved"   // readable evidence neither confirms nor contradicts
	CheckUnknown      = "unknown"      // the evidence could not be read
)

// AnchorCheck is the latest recheck of one claim.
type AnchorCheck struct {
	NoteID    string
	State     string
	Reason    string
	CheckedAt time.Time
	// ChangedAt is when State last changed.
	ChangedAt time.Time
}

// How far to rely on a claim.
const (
	UseAnswer      = "answer"       // state it, with its citation
	UseVerifyFirst = "verify_first" // say it must be verified before relying on it
	UseLead        = "lead"         // an unconfirmed hint, never a fact
	UseWithheld    = "withheld"     // not served
)

// Use decides how far an assistant may rely on a claim at now. check is the
// claim's latest recheck, nil when none has run. A current human-attested claim
// can be answered when readable evidence is unobserved; unreadable evidence
// remains withheld for assets and verify_first for accounts.
func Use(n Note, check *AnchorCheck, now time.Time, lastCheckFreshWithin time.Duration) string {
	use := useOf(n, check, now, lastCheckFreshWithin)
	if n.Status == StatusProposed && use != UseWithheld && (use != UseAnswer || !observedAgrees(n, check)) {
		// No person has attested it: whatever the graph says, it is a lead.
		return UseLead
	}
	return use
}

// observedAgrees reports whether the graph itself confirms a claim read from a
// repo's file: its latest recheck, which useOf already found current, is fresh.
// It is the only thing besides a person's acceptance that lifts such a claim
// above a lead. An agent's proposal is never lifted by it.
func observedAgrees(n Note, check *AnchorCheck) bool {
	return n.Origin != "" && n.SubjectKind == SubjectAccount && check != nil && check.State == CheckFresh
}

func useOf(n Note, check *AnchorCheck, now time.Time, lastCheckFreshWithin time.Duration) string {
	if n.Expired(now) || (n.Origin != "" && !n.SourceUnreadAt.IsZero()) {
		return UseWithheld
	}
	if check != nil && check.State != CheckFresh && check.State != CheckContradicted && check.State != CheckUnobserved {
		if n.SubjectKind == SubjectAccount {
			return UseVerifyFirst
		}
		return UseWithheld
	}
	switch {
	case n.VerifyBy.IsZero() || !now.Before(n.VerifyBy):
		return UseVerifyFirst
	case check != nil && check.State == CheckContradicted:
		return UseVerifyFirst
	case NeedsCheck(n) && (check == nil || checkStale(check, now, lastCheckFreshWithin)):
		return UseVerifyFirst
	case check != nil && check.State == CheckUnobserved && (n.Status != StatusConfirmed || checkStale(check, now, lastCheckFreshWithin)):
		return UseVerifyFirst
	}
	return UseAnswer
}

// checkStale reports whether a check is too old to rely on, or stamped in the future.
func checkStale(c *AnchorCheck, now time.Time, within time.Duration) bool {
	return c.CheckedAt.IsZero() || now.Sub(c.CheckedAt) > within || c.CheckedAt.After(now.Add(maxCheckSkew))
}

// Visible reports whether a caller may be told a claim exists. An unscoped
// caller (no estatescope on ctx; scoped false) sees every claim. A scoped
// caller sees one only when an admin put it, or every credential, in the
// claim's audience AND the claim's subject is in scope: an asset's account, or
// the account itself. assetAccount is the account of an asset subject. A claim
// whose account cannot be established, or on a finding, is not visible to a
// scoped caller.
func Visible(n Note, scope estatescope.Scope, scoped bool, assetAccount string) bool {
	if !scoped {
		return true
	}
	return audienceAdmits(n, scope) && subjectInScope(n, scope, assetAccount)
}

// subjectInScope reports whether a claim's subject is in the scope: an asset's
// account, the account itself, or the estate.
func subjectInScope(n Note, scope estatescope.Scope, assetAccount string) bool {
	switch n.SubjectKind {
	case SubjectAsset:
		return scope.Has(assetAccount)
	case SubjectAccount:
		return scope.Has(n.SubjectID)
	case SubjectEstate, SubjectRepo:
		return true // a repo belongs to no account: the audience alone decides
	}
	return false
}

// audienceAdmits reports whether a scoped caller is in the claim's audience.
func audienceAdmits(n Note, scope estatescope.Scope) bool {
	if len(scope.Accounts()) == 0 {
		return false
	}
	return slices.Contains(n.Audience, AudienceAll) || slices.ContainsFunc(n.Audience, scope.Has)
}

// Observation is what one recheck concluded about a claim: State is one of
// the Check* states and Reason says what the evidence showed.
type Observation struct {
	State  string
	Reason string
}

// NextCheck records an observation as the claim's latest check. Only fresh,
// contradicted, missing and unobserved are taken as given; anything else is unknown, so a
// caller cannot write a state the evidence did not earn. ChangedAt moves only
// when the state does.
func NextCheck(noteID string, prev *AnchorCheck, o Observation, now time.Time) AnchorCheck {
	c := AnchorCheck{NoteID: noteID, State: o.State, Reason: o.Reason, CheckedAt: now, ChangedAt: now}
	switch o.State {
	case CheckFresh, CheckContradicted, CheckMissing, CheckUnobserved:
	default:
		c.State = CheckUnknown
	}
	if prev != nil && prev.State == c.State && !prev.ChangedAt.IsZero() {
		c.ChangedAt = prev.ChangedAt
	}
	return c
}
