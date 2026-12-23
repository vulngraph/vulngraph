package respond

import "github.com/vulngraph/vulngraph/internal/app/asset"

// ExposureFlags are crisp signals derived (in code, not by the LLM) from the
// resource's exposed_to_internet edges and its peer findings — the toxic-combo
// axes the model keys on.
type ExposureFlags struct {
	// InternetFacing is confirmed exposure: a confirmed-tier exposed_to_internet
	// edge, or a current exposure finding on the resource. Possible-tier
	// exposure is EdgeTier, never folded in here.
	InternetFacing bool
	Privileged     bool
	// PublicRepository is a current github-public-repo finding on the
	// resource: its source is disclosed. It is never folded into
	// InternetFacing, since a public repository is not a reachable runtime.
	PublicRepository bool
	// PeersKnown means the peer read completed below its result cap, or
	// the finding has no resource to query. Positive flags still stand when
	// another peer might have gone unobserved.
	PeersKnown bool
	// EdgeTier is the strongest tier on the resource's exposed_to_internet
	// edges (asset.PublicAccessConfirmed, PublicAccessPossible), or
	// asset.PublicAccessNone when the read found none. Meaningful only when
	// EdgeKnown.
	EdgeTier string
	// EdgeKnown means the edge read completed, or the finding has no resource
	// to query. False (read failed, no lineage seam) is exposure unmeasured.
	EdgeKnown bool
}

// Measured reports whether both evidence sources were read, so that the absence
// of exposure is an observation and not a gap.
func (e ExposureFlags) Measured() bool { return e.PeersKnown && e.EdgeKnown }

// PossiblyExposed reports possible-tier exposure: configuration that permits
// reach from the internet without proving it.
func (e ExposureFlags) PossiblyExposed() bool {
	return e.EdgeKnown && e.EdgeTier == asset.PublicAccessPossible
}

// Observations renders affirmative evidence even if the evidence was
// incomplete. A missing flag with an unread source has no measured value, and
// possible-tier exposure is "possible", never "false".
func (e ExposureFlags) Observations() (internetFacing, privileged string) {
	switch {
	case e.InternetFacing:
		internetFacing = "true"
	case e.PossiblyExposed():
		internetFacing = "possible"
	case e.Measured():
		internetFacing = "false"
	default:
		internetFacing = "unknown"
	}
	switch {
	case e.Privileged:
		privileged = "true"
	case e.PeersKnown:
		privileged = "false"
	default:
		privileged = "unknown"
	}
	return internetFacing, privileged
}
