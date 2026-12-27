package graphstore

import (
	"slices"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// SyncMetadataKeys declares every asset metadata key the graph engine loader reads. It is
// the projection the bulk sync asks ClickHouse-side readers for, so anything absent
// here arrives as an empty string in the graph.
//
// It is a declared projection rather than "load all of it" because the raw
// metadata JSON is dominated by keys this loader never touches (large
// permission/policy blobs on IAM and k8s asset types) and decoding all of it
// is the worker's largest single heap item at scale.
// The loader needs a handful of small keys per asset.
//
// It is a registry with a guard test rather than a literal at the call site
// because an incomplete projection does NOT fail — it silently empties a graph
// column, the same defect class as the label-promotion drops and the identity
// suppression bug. TestSyncMetadataKeysCoverNodeLoader derives the real set
// from the package's own source and fails on any drift in either direction,
// so adding a Metadata read without declaring it here breaks the build rather
// than the graph.
//
// Keep sorted — the guard test compares against a sorted derivation.
var SyncMetadataKeys = []string{
	"admin_known",         // IamRole admin signal: is_admin was decided (ciem.StampAdmin)
	"admin_unless_scp",    // IamRole admin signal: admin unless the unread SCPs say otherwise
	"classification",      // storage node data classification
	"days_until_expiry",   // certificate expiry (appendCertValues)
	"ecosystem",           // package node
	"encryption",          // S3 SSE algorithm (assetEncrypted)
	"expires_at",          // certificate expiry
	"expiring_soon",       // certificate expiry
	"federated_provider",  // IamRole trust's IdP: an EKS OIDC issuer (reach_federated.go)
	"federated_trust",     // IamRole trust's IdP kind (reach_federated.go)
	"grants_admin",        // trust/permission node
	"ingress",             // security-group ingress rules (securityGroupPublicTier)
	"ingress_rules",       // security-group ingress rule count: "0" is read and empty
	"instances",           // Classic Load Balancer registrations; absent = unread (reach_targets.go)
	"ipv4_prefixes",       // instance's delegated prefixes an IP target resolves into (reach_targets.go)
	"is_admin",            // IamRole admin signal, read only beside admin_known
	"load_balancer_arns",  // target group's balancers (reach_targets.go)
	"oidc_issuer",         // k8s_cluster's issuer: an EKS cluster a connector read (reach_federated.go)
	"private_ips",         // instance's interface addresses an IP target resolves to (reach_targets.go)
	"public",              // config-level public exposure (assetPublic)
	"public_access",       // public tier: confirmed vs possible (assetPublicTier)
	"publicly_accessible", // RDS/CloudSQL network reachability
	// k8s_cluster listed every ServiceAccount (reach_federated.go)
	"service_accounts_complete",
	"storage_encrypted", // RDS encryption (assetEncrypted)
	"target_type",       // target group's target kind (reach_targets.go)
	"targets",           // target group registrations; absent = unread (reach_targets.go)
	"trust_entry",       // identity trust node
	"type",              // load balancer kind: classic (reach_targets.go)
	"version",           // package node
	"vpc_id",            // VPC a target group's candidates share (reach_targets.go)
}

// SyncProjection is what the bulk sync asks asset readers to materialise: the
// metadata keys above plus every registry ConfirmedBy key (markConfirmed
// reads those through graphschema, never by literal) and every key the blast
// target floor reads (asset.TargetGateKeys, through asset.TargetGates), and
// no Tags at all.
//
// Tags are skipped because nothing under internal/app/graphstore reads them —
// the loader's column list (nodeCSVCols) has no tag column, and decoding them
// just to discard them is real heap cost at corpus scale. Other consumers DO
// need Tags (the asset API, correlate's deploys_to label matching, enrich's
// production-traffic safety guard, the respond context pack) and they read
// through different queries, so this narrows only the graph's own read.
func SyncProjection() asset.SyncProjection {
	return asset.SyncProjection{
		MetadataKeys:     syncMetadataProjection(),
		SkipTags:         true,
		EdgePropertyKeys: SyncEdgePropertyKeys(),
	}
}

// syncMetadataProjection is SyncProjection's metadata keys, sorted and
// deduplicated.
func syncMetadataProjection() []string {
	keys := slices.Concat(SyncMetadataKeys, graphschema.ConfirmedByKeys(), graphschema.BlastLowerBoundMetadataKeys(), asset.TargetGateKeys)
	slices.Sort(keys)
	return slices.Compact(keys)
}

// SyncEdgePropertyKeys is every edge property key the graph loader reads, DERIVED from
// the rel specs rather than listed, so a new rel column cannot silently lose its value.
//
// Three sources, and all three are load-bearing:
//   - engineRelSpec rowKeys — the property columns each rel table declares. Missing one
//     here loads that column empty on every row.
//   - "origin" and "matched" — edgeRowValue's fallback chain for "via" (dns_points_to
//     stamps "matched"), so they are read even though no spec names them.
//   - asset.EdgePropPublicAccess — the exposure TIER, read by reach.go and node_rows.go
//     to tell a confirmed public path from one that is merely permitted. Dropping it
//     would silently promote every "possible" exposure to confirmed.
//
// A large share of raw edge property entries are keys nothing in this package
// reads (correlate provenance that never reaches the graph engine), so projecting is worth
// the plumbing.
func SyncEdgePropertyKeys() []string {
	seen := map[string]bool{
		"origin":                   true, // edgeRowValue via-fallback
		"matched":                  true, // dns_points_to via-fallback
		asset.EdgePropPublicAccess: true, // exposure tier (reach.go, node_rows.go)
	}
	for _, spec := range engineRelSpec {
		for _, p := range spec.prop {
			seen[p.rowKey] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
