package note

import (
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// CheckFreshWithin is how recent the latest recheck of an asset claim must be
// for the claim to be answered from. The job runs hourly; a few missed runs
// make the claim "verify first", never silently current.
const CheckFreshWithin = 3 * time.Hour

// Anchor check states: what the latest recheck found when it compared the
// claim with the graph.
const (
	CheckFresh   = "fresh"   // the graph still shows what it showed when the claim was baselined
	CheckChanged = "changed" // it shows something else now
	CheckMissing = "missing" // the asset is gone from inventory
	CheckUnknown = "unknown" // the evidence could not be read or is stale
)

// AnchorCheck is the latest recheck of one claim.
type AnchorCheck struct {
	NoteID              string
	BaselineFingerprint string
	CurrentFingerprint  string
	State               string
	Reason              string
	CheckedAt           time.Time
	// ChangedAt is zero unless State is CheckChanged.
	ChangedAt time.Time
}

// How far to rely on a claim.
const (
	UseAnswer      = "answer"       // state it, with its citation
	UseVerifyFirst = "verify_first" // say it must be verified before relying on it
	UseLead        = "lead"         // an unconfirmed lead, never a fact
	UseWithheld    = "withheld"     // not served
)

// Use decides how far an assistant may rely on a claim at now. check is the
// claim's latest recheck, nil when none has run. Anything not positively known
// to be current is never UseAnswer.
func Use(n Note, check *AnchorCheck, now time.Time, lastCheckFreshWithin time.Duration) string {
	if n.Expired(now) {
		return UseWithheld
	}
	if check != nil && check.State != CheckFresh && check.State != CheckChanged {
		return UseWithheld
	}
	switch {
	case n.VerifyBy.IsZero() || !now.Before(n.VerifyBy):
		return UseVerifyFirst
	case check != nil && check.State == CheckChanged:
		return UseVerifyFirst
	case NeedsCheck(n) && (check == nil || check.CheckedAt.IsZero() || now.Sub(check.CheckedAt) > lastCheckFreshWithin):
		return UseVerifyFirst
	case n.Status == StatusProposed:
		return UseLead
	}
	return UseAnswer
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
	if len(scope.Accounts()) == 0 {
		return false
	}
	if !slices.Contains(n.Audience, AudienceAll) && !slices.ContainsFunc(n.Audience, scope.Has) {
		return false
	}
	switch n.SubjectKind {
	case SubjectAsset:
		return scope.Has(assetAccount)
	case SubjectAccount:
		return scope.Has(n.SubjectID)
	case SubjectEstate:
		return true
	}
	return false
}

// Observation is what one recheck read about a claim's asset. Fingerprint is
// empty unless the evidence was read; State is then CheckMissing or
// CheckUnknown and Reason says why.
type Observation struct {
	Fingerprint string
	State       string
	Reason      string
}

// NextCheck folds an observation into a claim's recheck history. The first
// successful read is the baseline and is fresh by definition. A later read is
// fresh while it matches the baseline and changed once it does not; ChangedAt
// is when it first stopped matching. An unreadable asset keeps the baseline
// and never reads as fresh.
func NextCheck(noteID string, prev *AnchorCheck, o Observation, now time.Time) AnchorCheck {
	c := AnchorCheck{NoteID: noteID, CheckedAt: now}
	if prev != nil {
		c.BaselineFingerprint = prev.BaselineFingerprint
	}
	if o.Fingerprint == "" {
		c.State, c.Reason = o.State, o.Reason
		if c.State != CheckMissing {
			c.State = CheckUnknown
		}
		return c
	}
	c.CurrentFingerprint = o.Fingerprint
	switch c.BaselineFingerprint {
	case "":
		c.BaselineFingerprint, c.State = o.Fingerprint, CheckFresh
	case o.Fingerprint:
		c.State = CheckFresh
	default:
		c.State = CheckChanged
		c.Reason = "the repo, path or owner the graph shows differs from when this claim was last checked"
		c.ChangedAt = now
		if prev != nil && prev.State == CheckChanged && !prev.ChangedAt.IsZero() {
			c.ChangedAt = prev.ChangedAt
		}
	}
	return c
}
