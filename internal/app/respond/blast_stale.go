package respond

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

// outageContext is the context fingerprint planFor may reuse a plan on: the
// decision fingerprint without its blast-radius membership, and only while no
// correlation sweep is current (asset.BlastRadius.SweepOutage). The walk then
// returns its seed alone, so the full fingerprint changes though nothing about
// the finding did. Empty otherwise, so only the full fingerprint matches. A
// resource the newest sweep has not reached yet is not an outage: its first
// measured walk is new context, and it is reasoned as usual.
func outageContext(br asset.BlastRadius, in reasoncache.FingerprintInput) string {
	if !br.SweepOutage {
		return ""
	}
	return reasoncache.ContextFingerprint(in)
}

// freshnessOnly reports a plan reused on outageContext alone: everything the
// fingerprint covers but the blast membership is unchanged. Reasoning again
// would spend an LLM call per finding when an outage starts and again when it
// ends, and recording or notifying it would report a change in freshness
// alone. So it is neither recorded, notified, counted as a repeat nor cached,
// and the entry from before the outage is what the next measured walk is
// compared against: a change the gate or memory made meanwhile is recorded
// then. A finding whose band, KEV, check or exposure changed misses here and
// is reasoned, recorded and notified as usual.
func freshnessOnly(reused bool, fp string, cached reasoncache.Entry) bool {
	return reused && cached.Fingerprint != fp
}
