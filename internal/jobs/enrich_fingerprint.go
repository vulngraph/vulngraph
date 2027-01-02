package jobs

import (
	"context"
	"strings"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// fingerprintInput projects a finding's static fields onto FingerprintInput.
// Used by tests and as the base for fingerprintFor (which adds graph context).
func fingerprintInput(f finding.Finding) enrichcache.FingerprintInput {
	var gkeExposure string
	if f.Source == "cspm" && f.CheckID == "gcp-gke-public-endpoint" {
		gkeExposure = "unverified"
		if f.Metadata[finding.GKEOpenEndpointKey] == "true" {
			gkeExposure = "verified"
		}
	}
	var escalation string
	if f.Type == "ciem_privesc" {
		escalation = f.Metadata[finding.EscalationKey]
	}
	return enrichcache.FingerprintInput{
		FindingID:           f.ID,
		Source:              f.Source,
		CheckID:             f.CheckID,
		Type:                f.Type,
		Severity:            string(f.Severity),
		ResourceID:          f.ResourceID,
		KnownExploited:      f.KnownExploited,
		RootCause:           rootCauseCounts(f),
		SecretValidity:      f.Metadata[finding.SecretValidityKey],
		GKEEndpointEvidence: gkeExposure,
		Escalation:          escalation,
		ThreatEvidence:      threatEvidence(f),
	}
}

// threatEvidence is enrichcache.FingerprintInput.ThreatEvidence: a threat
// finding's GuardDuty update time (finding.GuardDutyUpdatedAtKey), "" for
// any other finding. GuardDuty stamps it on every rewrite of the finding,
// a new source IP in its description included, so it stands for the
// description here: the reads that compare this fingerprint without
// enriching (the sync's observation diff, the drift sweep's check) load
// named metadata keys and never the description, and hashing the
// description would mark every threat finding changed on every pass.
// respond's evidence fingerprint, which reads the whole finding, hashes the
// description itself.
func threatEvidence(f finding.Finding) string {
	if f.Type != "threat" {
		return ""
	}
	return f.Metadata[finding.GuardDutyUpdatedAtKey]
}

// rootCauseMetaKeys are the membership counts of each root-cause finding kind
// that decide whether it must re-score (enrichcache.FingerprintInput.RootCause).
var rootCauseMetaKeys = map[string][]string{
	"base_image": {"base_layer_kev", "base_layer_cves", "running_images", "exposed_workloads", asset.MetaWorkloadExposed},
	"vm_vuln":    {"affected_instances", "exposed_instances"},
}

func rootCauseCounts(f finding.Finding) string {
	keys := rootCauseMetaKeys[f.Source]
	if len(keys) == 0 {
		return ""
	}
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + f.Metadata[k]
	}
	return strings.Join(parts, ",")
}

// observationMetadataKeys are the finding metadata keys any source's static
// fingerprint reads; a producer loads only these from the stored version.
func observationMetadataKeys() []string {
	keys := []string{finding.SecretValidityKey, finding.GKEOpenEndpointKey, finding.EscalationKey, finding.GuardDutyUpdatedAtKey}
	for _, source := range []string{"base_image", "vm_vuln"} {
		keys = append(keys, rootCauseMetaKeys[source]...)
	}
	return keys
}

// observationUnchanged reports whether a re-observed finding carries the same
// producer-written fingerprint inputs as its stored version. It is
// fingerprintInput on both sides, so a field added there is compared here.
// KnownExploited is an enrichment output the producer row does not hold, and
// graph context is not in the row at all: neither can change by re-observation.
func observationUnchanged(stored, observed finding.Finding) bool {
	before, after := fingerprintInput(stored), fingerprintInput(observed)
	before.KnownExploited, after.KnownExploited = false, false
	return before == after
}

// observationDiff is how sync asks the finding service which findings to
// re-enrich. A finding on a changed asset counts as changed even when its own
// row is identical: the asset's change is what may have moved its exposure. A
// nil changedAssets means the sync could not tell which assets changed, so
// every asset is treated as changed.
func observationDiff(changedAssets map[string]bool) finding.ObservationDiff {
	return finding.ObservationDiff{MetadataKeys: observationMetadataKeys(), PeerResources: enrich.ChangedPeerResources, Unchanged: func(stored, observed finding.Finding) bool {
		return changedAssets != nil && !changedAssets[observed.ResourceID] && observationUnchanged(stored, observed)
	}}
}

// fingerprintFor builds the full FingerprintInput for a finding, enriching the
// static fields with graph context when a GraphContextProvider is wired, and
// returns the graph context to store beside it.
//
// A graph read that errors — or a reachability lookup the graph engine cannot answer
// because the node is missing mid-rebuild — is not a measurement: that field
// carries prev's last measured value forward (enrichcache.CarryForward). Hashing
// its zero value instead ("not exposed", "" reach) would change the
// fingerprint, force a full enrich and an alert, then do it again when the read
// recovers.
//
// IsExposedEdge and PrivescBucket run in parallel to halve wait time on pool
// contention. After nodeSignalsCache pre-population in SyncFromSources, both
// are typically cache hits (zero the graph engine latency), but parallelism guards cold starts.
func (w *EnrichWorker) fingerprintFor(ctx context.Context, f finding.Finding, prev enrichcache.GraphContext) (enrichcache.FingerprintInput, enrichcache.GraphContext) {
	in := fingerprintInput(f)
	in.CorrelationStale = w.correlationStale(ctx, f)
	in.RepoSBOMCoverage = w.repoSBOMCoverageFor(ctx, f)
	if w.graph == nil || f.ResourceID == "" {
		return in, enrichcache.GraphContext{}
	}
	// A panic in any w.graph.* call (nil-map access, the graph engine driver panic) must not
	// take down the enrich worker — the parent frame isn't on the goroutine stack.
	recoverSignal := func(name string) {
		if p := recover(); p != nil {
			log.FromContext(ctx).Error().Interface("panic", p).
				Str("finding_id", f.ID).Str("signal", name).
				Msg("enrich: fingerprint signal goroutine panicked")
		}
	}
	var (
		m  enrichcache.Measured
		wg sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer recoverSignal("is_exposed")
		if exposed, err := w.graph.IsExposedEdge(ctx, f.ResourceID); err == nil {
			in.IsExposed, m.Exposed = exposed, true
		}
	}()
	go func() {
		defer wg.Done()
		defer recoverSignal("privesc_bucket")
		if bucket, err := w.graph.PrivescBucket(ctx, f.ResourceID); err == nil {
			in.PrivescBucket, m.Privesc = bucket, true
		}
	}()
	// Reachability bucket — only when the provider supports it (graph engine). The non-graph-engine
	// fallback doesn't, so ReachBucket stays "" and never churns the cache there.
	if r, ok := w.graph.(interface {
		InternetHops(context.Context, string) (int, bool, error)
	}); ok {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer recoverSignal("internet_hops")
			hops, found, measured, err := internetHopsRead(ctx, r, w.graph, f.ResourceID)
			if err == nil && (found || measured) {
				// A measured miss is a built graph that answered and does not
				// hold the node: the resource left the inventory, so its reach
				// is unknown now. Carrying the last "none" forward kept a -25
				// "no internet path" and a contained class standing beside a
				// Where line that said the exposure is unknown.
				in.ReachBucket, m.Reach = enrichcache.ReachBucketFor(hops, found), true
			}
		}()
	}
	wg.Wait()
	return enrichcache.CarryForward(in, m, prev)
}

// internetHopsRead reads reach for the fingerprint: InternetHopsMeasured when
// the provider can say whether a miss is a measurement, else InternetHops,
// whose miss is never one.
func internetHopsRead(ctx context.Context, r interface {
	InternetHops(context.Context, string) (int, bool, error)
}, g GraphContextProvider, id string) (hops int, found, measured bool, err error) {
	if mr, ok := g.(interface {
		InternetHopsMeasured(context.Context, string) (int, bool, bool, error)
	}); ok {
		return mr.InternetHopsMeasured(ctx, id)
	}
	hops, found, err = r.InternetHops(ctx, id)
	return hops, found, found, err
}

// correlationStale reports a read marker showing no current correlation sweep,
// for a finding on a resource (the only kind with a blast walk). The scorer
// then reads every blast radius unmeasured, so the fingerprint must move: a
// version-only or change-gated skip would otherwise leave the stored factors
// saying "0 reachable assets" until the freshness backstop. A failed read is
// not a measurement and leaves the fingerprint as it was.
func (w *EnrichWorker) correlationStale(ctx context.Context, f finding.Finding) bool {
	if w.sweep == nil || f.ResourceID == "" {
		return false
	}
	current, err := w.sweep.CorrelationCurrent(ctx)
	return err == nil && !current
}
