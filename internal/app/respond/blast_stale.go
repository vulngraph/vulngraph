package respond

import "github.com/vulngraph/vulngraph/internal/app/asset"

// freshnessOnly reports a decision that reused its cached plan only because
// no current correlation sweep stands behind the blast walk (asset.BlastRadius.
// Stale). The walk returned the seed alone, so its blast membership, and with
// it the fingerprint, changed though nothing about the resource did. Reasoning
// again would spend an LLM call per finding when a correlate outage starts and
// again when it ends, and recording or notifying a conclusion that moved would
// report a change in freshness alone. So the cached plan is reused, the
// decision is not recorded, notified or cached, and the entry from before the
// outage is what the next measured walk is compared against.
func freshnessOnly(reused bool, br asset.BlastRadius) bool {
	return reused && br.Stale
}
