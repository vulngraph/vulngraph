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
	// PrivescPeer is a current ciem_privesc finding on the resource: a
	// privilege-escalation path through it. Its absence says nothing about how
	// privileged the identity itself is (that is the CIEM privilege_tier).
	PrivescPeer bool
	// PublicRepository is a current github-public-repo finding on the
	// resource: its source is disclosed. It is never folded into
	// InternetFacing, since a public repository is not a reachable runtime.
	PublicRepository bool
	// PeersKnown means the flag-bearing peers were all read: the peer read
	// completed below its result cap, or, when it hit the cap, the CSPM-only
	// read (the only findings that carry a flag) did; or the finding has no
	// resource to query. Positive flags still stand when another peer might
	// have gone unobserved.
	PeersKnown bool
	// EdgeTier is the strongest tier on the resource's exposed_to_internet
	// edges (asset.PublicAccessConfirmed, PublicAccessPossible), or
	// asset.PublicAccessNone when the read found none. Meaningful only when
	// EdgeKnown.
	EdgeTier string
	// EdgeKnown means the edge read completed, or the finding has no resource
	// to query. False (read failed, no lineage seam) is exposure unmeasured.
	EdgeKnown bool
	// EdgeUnknown says why EdgeKnown is false (asset.ExposureUnknown). The
	// decision fingerprint files an outage (ExposureUnknownNoSweep) with the
	// blast walk's parts, leaves out a re-collected asset awaiting the next
	// sweep, and keeps every other reason as context (fingerprintParts). Not
	// served: EdgeKnown says it is unknown to a reader.
	EdgeUnknown asset.ExposureUnknown `json:"-"`
	// MemberTier is, for a security group no exposure rule grades, the
	// strongest exposure claim among its members (confirmed or possible) and
	// MemberExposed the members at it: what the group's rules expose. ""
	// says nothing, since membership edges do not model every member.
	// MemberComplete says every member the membership edges name was read;
	// false, a possible tier is no statement about the rest.
	MemberTier     string   `json:"-"`
	MemberExposed  []string `json:"-"`
	MemberComplete bool     `json:"-"`
}

// Measured reports whether both evidence sources were read, so that the absence
// of exposure is an observation and not a gap.
func (e ExposureFlags) Measured() bool { return e.PeersKnown && e.EdgeKnown }

// PossiblyExposed reports possible-tier exposure: configuration that permits
// reach from the internet without proving it.
func (e ExposureFlags) PossiblyExposed() bool {
	return e.EdgeKnown && e.EdgeTier == asset.PublicAccessPossible
}

// PublicAccess is asset.PublicAccessOf over these flags: observed, possible
// or "". An exposure finding's check can see a public endpoint that the
// exposure rules, weighing what guards it, grade possible; that is then
// possible, as enrichment's stored reason and factor say.
func (e ExposureFlags) PublicAccess() string {
	return asset.PublicAccessOf(e.InternetFacing, e.EdgeTier, e.EdgeKnown)
}

// ObservedPublicAccess reports public access a reader may call observed
// (PublicAccess).
func (e ExposureFlags) ObservedPublicAccess() bool {
	return e.PublicAccess() == asset.PublicAccessObserved
}

// ExposureModeledPath is the rolled-up exposure tier of a package whose
// workloads have no exposure edge of their own but sit on a modeled internet
// path: the reach the finding's must-fix verdict already rests on.
const ExposureModeledPath = "reachable"

// ModeledReach reports that a modeled internet path reaches the resource, or
// a workload running it, without a direct exposure edge proving it.
func (e ExposureFlags) ModeledReach() bool {
	return e.EdgeKnown && e.EdgeTier == ExposureModeledPath
}

// Observations renders affirmative evidence even if the evidence was
// incomplete. A missing flag with an unread source has no measured value, and
// possible-tier exposure is "possible", never "false". The second value is
// the privesc peer finding, rendered with PrivescPeerNote so no reader takes
// "false" for "the identity is not privileged".
func (e ExposureFlags) Observations() (internetFacing, privescPeer string) {
	switch {
	case e.ObservedPublicAccess():
		internetFacing = "true"
	case e.PossiblyExposed():
		internetFacing = "possible"
	case e.ModeledReach():
		internetFacing = "reachable (modeled internet path, not an observed exposure)"
	case e.Measured():
		internetFacing = "false"
	default:
		internetFacing = "unknown"
	}
	switch {
	case e.PrivescPeer:
		privescPeer = "true"
	case e.PeersKnown:
		privescPeer = "false"
	default:
		privescPeer = "unknown"
	}
	return internetFacing, privescPeer
}

// PrivescPeerNote follows the privesc_peer_finding value wherever a model reads
// it: what false does and does not mean.
const PrivescPeerNote = " (a ciem_privesc finding on this resource; false means none was found, NOT that the identity is unprivileged)"
