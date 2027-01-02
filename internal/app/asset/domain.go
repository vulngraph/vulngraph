// Package asset owns the cloud asset inventory and the relationship graph
// between assets. Assets and edges are stored in
// ClickHouse; an asset is also a graph node, so blast radius is a bounded
// traversal over edges between asset IDs.
package asset

import (
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Provider is the cloud/source an asset came from.
type Provider string

const (
	ProviderOCI        Provider = "oci"
	ProviderCloudflare Provider = "cloudflare"
	ProviderAWS        Provider = "aws"
	ProviderGCP        Provider = "gcp"
	ProviderGitHub     Provider = "github"
	ProviderKubernetes Provider = "kubernetes"
	ProviderAzure      Provider = "azure"
)

// KnownProviders is every provider an asset can carry, and
// ProviderUnattributed, sorted: the values a provider filter can match.
// TestKnownProvidersCoverEveryProducer keeps it whole. okta and google are
// the identity collectors' providers.
var KnownProviders = []string{
	string(ProviderAWS), string(ProviderAzure), string(ProviderCloudflare), string(ProviderGCP),
	string(ProviderGitHub), "google", string(ProviderKubernetes), string(ProviderOCI), "okta", ProviderUnattributed,
}

// ProviderUnattributed is the facet label and filter value for assets with no
// provider: the image scanner's package assets, found inside scanned
// container images whose locations each carry their own provider. An empty
// string is no label at all, and as a filter value it means "any provider".
const ProviderUnattributed = "unattributed"

// Values for the `public_access` metadata key, set by collectors alongside
// `public` to grade what the public flag actually proves. Confirmed means the
// resource was observed unauthenticated-reachable (public bucket policy/ACL,
// function URL with no auth). Possible means configuration merely permits or
// does not prevent exposure — a missing public-access-block, an API behind
// optional authorizers, a network-reachable database that still requires
// credentials. graphstore grades Asset.public_tier from this key.
//
// Reachability correlation emits exposed_to_internet for BOTH tiers and copies
// the grade onto the edge under EdgePropPublicAccess — the tier decides how far
// from the internet the BFS starts and whether the node is LABELLED exposed, not
// whether the edge exists (see correlate/domain.go).
const (
	PublicAccessConfirmed = "confirmed"
	PublicAccessPossible  = "possible"
	// PublicAccessNone is an OBSERVATION, not a silence: the collector read the
	// resource policy and it grants nothing to the public. It exists so that an
	// absent key means one thing only — "not read" — because a check written as
	// `public_access == confirmed` cannot otherwise tell a clean result from a
	// blind one, and its silence gets scored as a pass either way.
	PublicAccessNone = "none"

	// EdgePropPublicAccess is the exposed_to_internet edge property carrying the
	// tier above. Declared here, beside the vocabulary it holds, so the producer
	// (correlate) and the two consumers (the graphstore reach BFS and the
	// ClickHouse exposure point-query) cannot drift on the spelling.
	EdgePropPublicAccess = "public_access"
)

// The github_repo metadata key carrying how much of the repository's SBOM the
// last sweep read, and its values. Only MetaSBOMCoverageComplete says the
// repository's depends_on edges are all of them; every other value, including
// an absent key, means they may be missing.
const (
	MetaSBOMCoverage     = "sbom_coverage"
	SBOMCoverageComplete = "complete"
	SBOMCoverageArchived = "not_collected_archived"
	// SBOMCoverageNotEnabled: the repository's dependency graph is off, so there
	// is no SBOM to read. It is not "unknown" (nothing later will read it) and
	// not clean (its dependencies are not covered).
	SBOMCoverageNotEnabled = "not_enabled"
)

// RepoSBOMCoverage counts the repositories of the latest listing, other than
// archived ones, by whether their SBOM was read. A package's absence from the
// depends_on edges proves nothing while Unread is above zero. NotEnabled
// repositories can never be read, so they do not count as Unread, and a
// package's absence says nothing about them either.
type RepoSBOMCoverage struct {
	Read       uint64
	Unread     uint64
	NotEnabled uint64
}

// Total is every repository whose SBOM can be read.
func (c RepoSBOMCoverage) Total() uint64 { return c.Read + c.Unread }

// FullyRead reports whether every repository expected to have an SBOM had it
// read, so a package's depends_on edges name every repository that declares
// it. No repositories at all is no coverage, not full coverage.
func (c RepoSBOMCoverage) FullyRead() bool { return c.Read > 0 && c.Unread == 0 }

// runtimeOnlyPurlTypes are the purl types of distribution packages: a
// package manager installs them into an image or onto a host, and the
// repository dependency graph Vulngraph reads (manifest SBOMs) does not
// declare them, so the runtime lineage (runs_package) is where they ship.
var runtimeOnlyPurlTypes = []string{"apk", "deb", "rpm", "alpm"}

// RuntimeOnlyPackage reports whether a package's deploy paths are its
// runtime lineage alone (runtimeOnlyPurlTypes): an unread repository SBOM
// lineage leaves no other path open for it, so where the runtime lineage
// resolved, its exposure rests on that lineage. Any other package can also
// ship through a repository that declares it, so an unread SBOM leaves its
// exposure unknown.
func RuntimeOnlyPackage(purl string) bool {
	typ, _, _ := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	return strings.HasPrefix(purl, "pkg:") && slices.Contains(runtimeOnlyPurlTypes, typ)
}

// Sweep is the completion marker of one full correlation sweep. ViewVersion is
// the derivation version taken before the sweep loaded its inventory view, so an
// asset last seen at or after it was not evaluated.
type Sweep struct {
	ViewVersion time.Time
	CompletedAt time.Time
}

// ExposureReachabilityRule is the correlation rule whose full sweep decides
// "no exposure edge" for an asset. Its marker is written only after every
// rule's edges, annotations and withdrawals of a full sweep were written, so it
// also stands behind the IAM and network edges a blast walk follows
// (SweepCovers).
const ExposureReachabilityRule = "internet_reachability"

// ExposureTierUnknown is the exposure answer when it could not be established:
// the edge read failed, or the collector could not grade the resource.
const ExposureTierUnknown = "unknown"

// ExposureUnknown says why an exposure tier is unknown (Service.ExposureAssess).
// The zero value means the tier is an answer.
type ExposureUnknown string

const (
	// ExposureUnknownReadFailed: the edge, marker or row read failed.
	ExposureUnknownReadFailed ExposureUnknown = "read_failed"
	// ExposureUnknownNotInInventory: no asset row names the resource.
	ExposureUnknownNotInInventory ExposureUnknown = "not_in_inventory"
	// ExposureUnknownNotEvaluated: no exposure rule evaluates its type.
	ExposureUnknownNotEvaluated ExposureUnknown = "not_evaluated"
	// ExposureUnknownClaimed: its own metadata claims an exposure, or that it
	// could not be graded, which no edge draws (ExposureClaimed).
	ExposureUnknownClaimed ExposureUnknown = "claimed"
	// ExposureUnknownNoSweep: no full sweep completed within the freshness
	// window, or its marker could not be read: a correlation outage, which
	// clears for every asset at once when correlation recovers.
	ExposureUnknownNoSweep ExposureUnknown = "no_sweep"
	// ExposureUnknownEphemeralGone: a pod, container or job dead by the
	// sweep's view, which the view left out.
	ExposureUnknownEphemeralGone ExposureUnknown = "ephemeral_gone"
	// ExposureUnknownNewAsset: first seen after the sweep's view
	// (FirstSeenAfterView), so no sweep has evaluated it yet.
	ExposureUnknownNewAsset ExposureUnknown = "new_asset"
	// ExposureUnknownRewritten: seen before the sweep's view, but its row was
	// written again after it, so the sweep did not evaluate what it now says.
	// It clears at the next sweep, and recurs after every collection.
	ExposureUnknownRewritten ExposureUnknown = "rewritten"
)

// ExposureEdgeTier grades an already established exposure candidate.
// Confirmation is something a producer has to say: an absent or unrecognized
// value is possible, and an observed none supplies no seed.
func ExposureEdgeTier(properties map[string]string) string {
	switch properties[EdgePropPublicAccess] {
	case PublicAccessConfirmed:
		return PublicAccessConfirmed
	case PublicAccessNone:
		return PublicAccessNone
	default:
		return PublicAccessPossible
	}
}

// Package-inventory known-ness, stamped by the cloud collectors on every VM
// (ec2_instance, gce_instance) so that "no runs_package edges" can never be read
// as "nothing vulnerable installed". MetaPackageInventory names where the VM's
// software inventory came from; PackageInventoryNone is an OBSERVATION that no
// usable inventory exists (agent not installed, offline, stale, denied, over a
// cost cap), and MetaPackageInventoryGap says which. An ABSENT key means the
// collector never asked, and reads exactly like none: only PackageInventoryKnown
// may license a claim built on the absence of a package.
//
// MetaPackageCVEMatchable is the second half of known-ness: an inventory whose
// packages no advisory source can fully match (no feed for the OS, an end-of-life
// release, binary names against a feed keyed by source package) can be missing
// CVEs, so a VM with a known inventory and zero CVE findings is still only clean
// when this is "true". MetaPackageCVEGap says why it is "false" (CVEGap* below).
const (
	MetaPackageInventory           = "package_inventory"
	MetaPackageInventoryGap        = "package_inventory_gap"
	MetaPackageInventoryObservedOn = "package_inventory_observed_on" // UTC date the agent captured it — a day, not an instant, so the asset hash stays stable between agent runs
	MetaPackageEcosystem           = "package_ecosystem"             // OSV ecosystem the packages were stamped with
	MetaPackageCVEMatchable        = "package_cve_matchable"
	MetaPackageCVEGap              = "package_cve_gap"

	PackageInventorySSM      = "ssm"
	PackageInventoryOSConfig = "osconfig"
	PackageInventoryDisk     = "disk" // read from a VM disk snapshot (agentless disk scan)
	PackageInventoryNone     = "none"

	// MetaDiskScan says whether a VM's disk was read: DiskScanScanned, or
	// DiskScanNotEnabled when the connector has not opted in, or DiskScanNone
	// when it is enabled but no readable disk produced an inventory.
	// MetaDiskScanGap is then the diskscan gap value. Absent reads as none.
	MetaDiskScan    = "disk_scan"
	MetaDiskScanGap = "disk_scan_gap"

	// MetaDiskContents says how far the disk scan's file walk got on a VM:
	// DiskContentsComplete or DiskContentsIncomplete. Absent means the files
	// were not read (the walk is off, or no disk was read), never "clean".
	// MetaDiskSecrets and MetaDiskMalware list what it found as "rule:fingerprint:path"
	// and "sha256:path"; an empty value on a complete walk is read-and-clean.
	MetaDiskContents = "disk_contents"
	MetaDiskSecrets  = "disk_secrets"
	MetaDiskMalware  = "disk_malware"

	// MetaDiskLanguagePackages says whether the language packages read from the
	// disk are everything installed (DiskContentsComplete) or only what a bound
	// left (DiskContentsIncomplete). Absent: the files were not read.
	MetaDiskLanguagePackages = "disk_language_packages"

	// MetaDiskContainerImages says whether the Docker images read from the disk
	// are every image its engine holds (DiskContentsComplete) or leave some out
	// (DiskContentsIncomplete: built locally, over the cap, or unreadable).
	// Absent: the files were not read.
	MetaDiskContainerImages = "disk_container_images"

	// MetaUserDataSecrets and its siblings list the credentials a collector
	// found on a workload, as variable names or "rule:fingerprint" pairs. They
	// feed exposed_secret nodes and the secret checks; CredentialMetadataKeys
	// keeps them off the wire.
	MetaUserDataSecrets = "userdata_secrets"
	MetaPlaintextEnv    = "plaintext_secret_env"
	MetaMetadataSecrets = "metadata_secrets"
	MetaConfigSecrets   = "config_secrets"

	DiskContentsComplete   = "complete"
	DiskContentsIncomplete = "incomplete"

	DiskScanScanned    = "scanned"
	DiskScanNotEnabled = "not_enabled"
	DiskScanNone       = "none"

	// CVEGapEOLDistro: the release is past end of life and its vendor publishes
	// no further advisories (CentOS Linux, Amazon Linux 1/2).
	CVEGapEOLDistro = "eol_distro"
	// CVEGapNoAdvisorySource: no advisory source covers the distribution.
	CVEGapNoAdvisorySource = "no_advisory_source"
	// CVEGapNoSourceNames: the source keys advisories by source package and the
	// inventory reports binary names only (dpkg via SSM, every GCP OS Config list).
	CVEGapNoSourceNames = "no_source_package_names"
	// CVEGapUnknownRelease: the release could not be read, so no release-scoped
	// advisory set can be chosen.
	CVEGapUnknownRelease = "unknown_release"
	// CVEGapAdvisorySourceDisabled: the advisory source covering the
	// distribution is switched off in this deployment (INTEL_OSV_DISABLED,
	// INTEL_ALAS_DISABLED, INTEL_ELSA_DISABLED, OFFLINE_MODE), so nothing is
	// matched against it.
	CVEGapAdvisorySourceDisabled = "advisory_source_disabled"
	// CVEGapPackageDBUnread: the scanned filesystem runs a known distribution
	// but its OS package database yielded no packages — an rpm database that
	// could not be read in full (corrupt, an unknown format, too large), or no
	// dpkg/apk/rpm database the scanner reads at all — so none of its OS
	// packages were inventoried.
	CVEGapPackageDBUnread = "package_db_unread"
	// CVEGapScanIncomplete: the image scan stopped before reading every layer
	// (the stream or retention cap, a corrupt or unreadable layer). Layers are
	// read newest-first, so what was lost is the oldest — usually the base
	// layer carrying os-release and the OS package database.
	CVEGapScanIncomplete = "scan_incomplete"
)

// MetaPublicIPKnown is "false" on an asset whose collector could not read
// whether it has a public IP this sweep (an Azure VM whose NIC read failed).
// Its PublicIP is then "" for want of an answer, not because the address went
// away, so change tracking keeps the last observed address rather than report
// a lost exposure.
const MetaPublicIPKnown = "public_ip_known"

// PublicIPUnread reports whether a's collector could not read its public IP.
func PublicIPUnread(a Asset) bool { return a.Metadata[MetaPublicIPKnown] == "false" }

// MetaAccessorsKnown is "false" on an asset whose collector could not read who
// may access it (a secret whose IAM policy read failed), so the inbound edges
// that would name its dependents were never emitted this sweep.
const MetaAccessorsKnown = "accessors_known"

// DependentsUnread reports whether a's inbound dependent edges are incomplete,
// because the collector could not read them or because the dependents are
// invisible to us by construction (an AWS service-linked role, or an IAM
// Identity Center role that people assume through the IdP, or an account root
// user, which no edge says anyone signs in as). A dependents
// count taken from the graph for such an asset is a lower bound, not a
// measurement: it must never support "nothing relies on this".
func DependentsUnread(a Asset) bool {
	return a.Metadata[MetaAccessorsKnown] == "false" || IsAWSServiceLinkedRole(a) || IsAWSReservedSSORole(a) ||
		graphschema.IsAWSAccountRoot(a.ID)
}

// IsAWSReservedSSORole reports whether a is an IAM role IAM Identity Center
// created under /aws-reserved/sso.amazonaws.com/. Its users assume it through
// the IdP, which leaves no can_assume edge in our graph, so zero inbound edges
// says nothing about who relies on it.
func IsAWSReservedSSORole(a Asset) bool {
	return a.Type == "iam_role" &&
		(strings.Contains(a.ID, ":role/aws-reserved/sso.amazonaws.com/") || strings.HasPrefix(a.Metadata["path"], "/aws-reserved/sso.amazonaws.com/"))
}

// IsAWSServiceLinkedRole reports whether a is an IAM role under the reserved
// /aws-service-role/ path. Only its AWS service assumes it, and AWS depends on
// it from inside the service, with no edge in our graph. Deliberately looser
// than a strict ARN grammar check: for "do dependents exist?" a false positive
// reads as unknown, a false negative as safe to change.
func IsAWSServiceLinkedRole(a Asset) bool {
	return a.Type == "iam_role" &&
		(strings.Contains(a.ID, ":role/aws-service-role/") || strings.HasPrefix(a.Metadata["path"], "/aws-service-role/"))
}

// Base-image identity of a container_image, as the image-vuln sweep recorded
// it (ADR 088). The keys are set on an in-memory copy of the image asset by the
// base-image job, never written to the assets table: several collectors
// rewrite a container_image row whole on every sync, so a scanner-written key
// there would be erased within one sync interval.
const (
	MetaBaseImage       = "base_image"        // the base image the image names; "" unless annotated
	MetaBaseImageDigest = "base_image_digest" // the named base's digest, when it gives one
	MetaBaseImageSource = "base_image_source" // annotation | os_release | unknown
	MetaBaseOS          = "base_os"           // base OS release coordinate ("Debian:12"); absent when unknown
	// MetaWorkloadExposed records direct or modeled workload reach, when known.
	MetaWorkloadExposed       = "workload_internet_exposed"
	MetaWorkloadReachMeasured = "workload_reach_measured" // excludes legacy direct-only negatives
)

// ImageBase is one container image's recorded base identity, keyed by the
// container_image asset id. A digest is immutable, so the identity of a
// scanned image never changes; ScannedAt is the last scan that confirmed it.
type ImageBase struct {
	ImageID         string
	BaseImage       string
	BaseImageDigest string
	BaseImageSource string
	BaseOS          string
	ScannedAt       time.Time
}

// PackageInventoryKnown reports whether a VM's runs_package edges are a complete
// observation of what is installed on it.
func PackageInventoryKnown(meta map[string]string) bool {
	v := meta[MetaPackageInventory]
	return v == PackageInventorySSM || v == PackageInventoryOSConfig || v == PackageInventoryDisk || v == PackageInventoryBYOA
}

// PackageCVEClaimable reports whether a VM's package inventory can support a CVE
// verdict either way: known, AND on an OS whose packages an advisory feed covers.
func PackageCVEClaimable(meta map[string]string) bool {
	return PackageInventoryKnown(meta) && meta[MetaPackageCVEMatchable] == "true"
}

// Asset is one discovered resource. ID is the provider-native identifier
// (ARN, GCP resource name, "org/repo") and is globally unique across providers.
type Asset struct {
	ID           string
	Name         string
	Type         string // ec2_instance, gcs_bucket, github_repo, ...
	Provider     Provider
	Region       string
	AccountID    string
	Endpoint     string
	PublicIP     string
	PrivateIP    string
	Domain       string
	Tags         map[string]string
	Metadata     map[string]string
	RiskScore    uint8 // 0-100
	DiscoveredAt time.Time
	LastSeen     time.Time

	// FirstDiscoveredAt is the asset's TRUE first observation, immutable under
	// re-collection — the asset-side twin of finding.FirstDetectedAt.
	// DiscoveredAt is NOT immutable: every collector stamps `now` on it on
	// every sweep, so it means "last collected", not "first discovered".
	// Service.Ingest pins FirstDiscoveredAt on every write by carrying the
	// previous value forward (Service.earliest), the same mechanism
	// finding.Service.RecordObserved uses. Zero means "unknown", never 1970.
	FirstDiscoveredAt time.Time
}

// SyncProjection narrows what a bulk sync read materialises in Go memory.
//
// It exists because the graph loader is the one reader that needs almost none of an
// asset's Tags/Metadata/edge properties, and decoding all of them for every asset in
// a full graph rebuild costs memory disproportionate to what's actually read — a
// meaningful multiple of RSS on a worker with a fixed memory budget.
//
// The zero value means "everything", so a reader that has not thought about projection
// keeps today's behaviour.
type SyncProjection struct {
	// MetadataKeys narrows Metadata to these keys before graph-source aggregation
	// and transport. Empty means every key.
	MetadataKeys []string
	// EdgePropertyKeys narrows each Edge's Properties to these keys. Empty means
	// every key.
	EdgePropertyKeys []string
	// SkipTags leaves Tags nil. Only safe for readers that never touch them —
	// graphstore is one (nothing under internal/app/graphstore reads .Tags), while the
	// asset API, correlate's deploys_to label matching, enrich's safety guard and the
	// respond context pack all do, and they use different queries.
	SkipTags bool
}

// Edge is a directed relationship between two assets, e.g. a security group
// "protects" an instance, or a repo "deploys_to" a workload.
type Edge struct {
	SrcID      string
	SrcType    string
	DstID      string
	DstType    string
	EdgeType   string // protects, runs_in, deploys_to, can_access, ...
	Properties map[string]string
}

// PackageRunner is one runner that shipped or depended on a package at some
// point inside graph_edges' TTL — the evidence a package's departure from the
// live inventory is judged on. A lapsed edge alone proves nothing: it lapses
// the same way when the runner's producer is down.
type PackageRunner struct {
	PackageID  string
	RunnerID   string
	RunnerType string
	EdgeType   string    // runs_package or depends_on
	EdgeAt     time.Time // the runner→package edge's newest stamp
	// InventoryAt is the runner's newest stamp on ANY edge of EdgeType: when
	// its producer last observed its package inventory. Producers write a
	// runner's edges only on a successful read, so InventoryAt well after
	// EdgeAt means the producer re-read the runner and the package was gone.
	InventoryAt time.Time
}

// AssetSyncResult is the outcome of the bulk asset fetch for the graph engine sync.
// Truncated is set when the fetch hit syncAssetLimit: the graph may be
// missing assets, so the build must treat its coverage as incomplete.
type AssetSyncResult struct {
	Assets    []Asset
	Truncated bool
}

// EdgeSyncResult is the outcome of a bulk edge fetch for the graph engine sync: the
// edges plus completeness accounting, so the graph build can distinguish "this
// node has no attack path" from "we didn't fetch the edges that would show one".
type EdgeSyncResult struct {
	Edges []Edge
	// TruncatedTypes marks edge types whose fetch hit a row cap — coverage for
	// them is partial (deterministically so: the bulk query orders before
	// capping, but partial nonetheless).
	TruncatedTypes map[string]bool
	// BulkPassFailed is set when the bulk-tier query errored entirely and the
	// sync continued with critical edges only.
	BulkPassFailed bool
	// ExposureUnswept is set when no full exposure sweep completed within the
	// edge freshness window (SweepFresh), or its marker could not be read. The
	// exposed_to_internet edges are the reach walk's seeds, so without a sweep
	// a missing seed is unmeasured rather than "not exposed", the same answer
	// Service.ExposureTier gives for each such asset.
	ExposureUnswept bool
	// ExposureView is the inventory view of the sweep behind the seeds, zero
	// when ExposureUnswept. An asset first seen after it was not evaluated
	// (FirstSeenAfterView), so the reach walk reads it unknown, never
	// unreachable, as SweepCovers does for its blast walk.
	ExposureView time.Time
	// ExposureSweptAt is when that sweep completed, zero when ExposureUnswept.
	// A graph built from these edges may call a node unreachable only while
	// the sweep is still fresh (SweepFresh): correlation that stops after the
	// build leaves the build's answer standing with nothing behind it.
	ExposureSweptAt time.Time
}

// FetchComplete reports whether the fetch covered every synced edge tier in
// full: no pass errored, no type hit a row cap. This is the completeness
// check — graphstore's fidelity gate refuses to publish a build for which it
// is false.
//
// ReachComplete (below) is a narrower, different check: it only asks about
// the Reach/Inherit edge types, which graphschema.TestReachAndInheritTypesAreCritical
// forces into the uncapped critical tier. In a healthy build ReachComplete is
// always true even when FetchComplete is false — it is a tier-misconfiguration
// detector, not a substitute for completeness. Do not use one in place of the
// other.
//
// Detail() renders the same facts for a log line and an alert annotation.
func (r EdgeSyncResult) FetchComplete() bool {
	return !r.BulkPassFailed && len(r.TruncatedTypes) == 0
}

// Detail describes the fetch's coverage in one operator-readable clause, for the log
// line and the refusal reason. Empty when coverage was complete.
func (r EdgeSyncResult) Detail() string {
	var parts []string
	if r.BulkPassFailed {
		parts = append(parts, "bulk pass errored")
	}
	if len(r.TruncatedTypes) > 0 {
		trunc := make([]string, 0, len(r.TruncatedTypes))
		for t := range r.TruncatedTypes {
			trunc = append(trunc, t)
		}
		sort.Strings(trunc)
		parts = append(parts, "types truncated at a row cap: "+strings.Join(trunc, ", "))
	}
	return strings.Join(parts, "; ")
}

// ReachComplete reports whether every edge type the internet_hops computation
// depends on (Reach types, plus Inherit types since reachability propagates
// across containment without costing a hop) was fetched without truncation,
// and whether a recent exposure sweep stands behind its seeds.
// When false, internet_hops must degrade to ReachUnknown (fail-open) instead
// of ReachNone — otherwise a finding whose real attack path is simply
// missing from the graph gets silently demoted to "contained".
func (r EdgeSyncResult) ReachComplete() bool {
	if r.ExposureUnswept {
		return false
	}
	for _, types := range []map[string]bool{
		graphschema.ReachEdgeTypes(),
		graphschema.InheritEdgeTypes(),
		graphschema.InheritReverseEdgeTypes(),
	} {
		for t := range types {
			if r.TruncatedTypes[t] {
				return false
			}
			if r.BulkPassFailed && graphschema.TierOf(t) == graphschema.TierBulk {
				return false
			}
		}
	}
	return true
}

// BlastRadius is the set of assets reachable from a seed asset within a hop
// budget, with the seed included at depth 0.
type BlastRadius struct {
	SeedID    string
	Assets    []Asset
	Edges     []Edge
	MaxDepth  int
	Truncated bool // hit the node budget before exhausting the frontier
	// Sentinels are the sentinel nodes the walk reached
	// (graphschema.SentinelNodeTypes): the internet, the wildcard secret, a
	// data class. They are concepts, not assets, so they are kept out of
	// Assets and out of every count.
	Sentinels []Asset `json:",omitempty"`
	// UnmeasuredReason is the walk error's person-facing reason when the
	// radius is structurally unmeasured (a *BlastUnwalkableError: a type no
	// walk leaves, or a walk that reached only sentinels). Set by the reader
	// that received the error, so the reason travels with the result.
	UnmeasuredReason string `json:",omitempty"`
	// SweepOutage is set with UnmeasuredReason when the walk is stale because
	// no correlation sweep is current at all (SweepOutage): a freshness gap
	// across the estate, not a change in what the resource reaches.
	SweepOutage bool `json:",omitempty"`
	// LowerBound, set on a measured radius, says why its count is a floor
	// (BlastLowerBound): the walk holds an identity part of whose reach the
	// graph does not model.
	LowerBound string `json:",omitempty"`
	// Via are the pods a workload's reach was taken through: in Assets, so
	// the walk draws them, but no part of the count (ReachableCount).
	Via []string `json:",omitempty"`
	// MemberFactsUnread: members' rows were not read, so their kinds are unknown.
	MemberFactsUnread bool `json:",omitempty"`
}

// AccountType is an asset row's account and type, all the account summary of
// a blast walk reads per node.
type AccountType struct {
	AccountID string
	Type      string
}

// BlastAccountCounts summarizes the same attacker-direction walk as BlastRadius.
// The seed is excluded. Accountless or missing assets each count independently.
// A truncated walk cannot establish the account distribution of the full graph.
type BlastAccountCounts struct {
	Total     int
	ByAccount map[string]int
	Truncated bool
	// LowerBound is BlastRadius.LowerBound for the same walk.
	LowerBound string
}

// Filter narrows a List query. Zero values mean "no filter". Provider/Type/
// Region/AccountID are exact matches; Search is a case-insensitive substring on
// name or id. Cursor is the opaque keyset token from a prior page.
type Filter struct {
	Provider  string
	Type      string
	Region    string
	AccountID string
	// AccountIn restricts to assets of these accounts: an agent limited to
	// some accounts (estatescope). Empty means no filter.
	AccountIn []string
	Search    string
	Exposed   bool // only assets with an ExposedToInternet edge
	MinScore  int  // only assets with risk_score >= MinScore (0 = no filter)
	// IDIn restricts to these asset ids. Empty means no filter, so a caller
	// whose id set came back empty answers with an empty page itself.
	IDIn []string
	// IDNotIn excludes these asset ids: a ranked order's unranked tail
	// (Lister.tail) lists what the ranking did not.
	IDNotIn []string
	Limit   int
	Cursor  string
	// The Assets page filters (domain_list.go). Term is the parsed search;
	// Search above stays the plain substring search older callers send.
	Kind       Kind
	Accounts   []string
	Regions    []string
	Term       SearchTerm
	Tags       []TagFilter
	Owner      OwnerFilter
	Exposure   string // PublicAccessConfirmed or PublicAccessPossible; Exposed is either
	SeenWithin time.Duration
	Running    RunningFilter
	Sort       ListSort
}

// Summary is the inventory breakdown that drives the asset filter UI: total
// count plus counts by provider and by type.
type Summary struct {
	Total      int
	ByProvider map[string]int
	ByType     map[string]int
}

// NormalizeImageRef lowercases a container image reference and strips its tag,
// digest and trailing punctuation, so "eu.gcr.io/p/svc:9f2c…", "eu.gcr.io/p/svc"
// and "EU.GCR.IO/p/svc@sha256:…" all key alike.
//
// It lives in the domain because the image→repo join keys BOTH sides with it:
// the GitHub collector normalises the references it harvests from repo text, and
// the correlate ImageOwnership rule normalises the live container_image names it
// joins them against. Two copies of these rules that drifted apart would drop
// the edge silently.
func NormalizeImageRef(ref string) string {
	ref = strings.ToLower(strings.TrimSpace(ref))
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	// A tag is the last ':' AFTER the last '/', so a port in the registry host
	// ("localhost:5000/img") is never mistaken for one.
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return strings.TrimRight(ref, "/.,;\"'")
}

var (
	ErrNotFound      = errors.New("asset: not found")
	ErrInvalidFilter = errors.New("asset: invalid filter")
	ErrBadCursor     = errors.New("asset: invalid cursor")
	// ErrCursorStale: a risk-tail cursor was cut under a risk generation a
	// sweep has since replaced; resuming it would skip or repeat rows.
	ErrCursorStale = errors.New("asset: cursor_stale")
	// ErrWorkloadNoPods: a workload controller has no pod in the inventory
	// yet, so its reach is unmeasured until they arrive (retryable).
	ErrWorkloadNoPods = errors.New("asset: workload has no pod in the inventory")

	// ErrWorkloadPods and ErrWorkloadWalk say which half of a workload's
	// reach could not be measured: listing its pods, or walking them.
	ErrWorkloadPods = errors.New("asset: workload pods unreadable")
	ErrWorkloadWalk = errors.New("asset: workload pod walk failed")

	// ErrBlastUnwalkable: the seed exists, but the graph cannot walk out of
	// an asset of its type (graphschema.BlastUnwalkedReason), so its blast
	// radius is unmeasured. It is never a radius of zero.
	ErrBlastUnwalkable = errors.New("asset: the graph does not walk this asset type")

	// ErrBlastStale: no full correlation sweep stands behind a walk from the
	// seed, so what the walk would reach is unmeasured: the sweep is older
	// than the edge freshness window, its marker could not be read, or the
	// seed was first seen after the newest sweep's inventory view. Unlike
	// ErrBlastUnwalkable it clears on its own once a sweep completes.
	ErrBlastStale = errors.New("asset: no current correlation sweep stands behind this walk")

	// ErrDeleted: the asset has a deletion proof no later observation
	// contradicts. Always returned together with ErrNotFound, so a reader
	// that only asks "is it there?" keeps its answer.
	ErrDeleted = errors.New("asset: deleted")
)

// CredentialMetadataKeys are the metadata keys that list a workload's
// credentials. Each one is a finding's detail, read by the secret checks and
// turned into exposed_secret nodes; none belongs in an asset response.
var CredentialMetadataKeys = []string{
	MetaUserDataSecrets, MetaPlaintextEnv, MetaMetadataSecrets, MetaConfigSecrets, MetaDiskSecrets,
}

// Alert-read coverage a GitHub sweep stamps on a github_repo: whether its
// code-scanning and secret-scanning alerts were read, and why not.
const (
	MetaCodeScanningAlerts         = "code_scanning_alerts"
	MetaCodeScanningAlertsReason   = "code_scanning_alerts_reason"
	MetaSecretScanningAlerts       = "secret_scanning_alerts"
	MetaSecretScanningAlertsReason = "secret_scanning_alerts_reason"
	// MetaCodeScanningAlertsReadAt and MetaSecretScanningAlertsReadAt are the
	// day (YYYY-MM-DD) the alerts were last read, beside a read state.
	MetaCodeScanningAlertsReadAt   = "code_scanning_alerts_read_at"
	MetaSecretScanningAlertsReadAt = "secret_scanning_alerts_read_at"
)

// unloggedMetadataKeys are never written to the change log: the credential
// keys (the 7-year asset_change_log must not hold what no response serves),
// the alert-read coverage, which describes a sweep, not a change to the
// resource, and an instance's pod-churned secondary addresses.
var unloggedMetadataKeys = append(slices.Clone(CredentialMetadataKeys),
	MetaCodeScanningAlerts, MetaCodeScanningAlertsReason, MetaCodeScanningAlertsReadAt, MetaPrivateIPs, MetaIPv4Prefixes,
	MetaSecretScanningAlerts, MetaSecretScanningAlertsReason, MetaSecretScanningAlertsReadAt, MetaReadScope)

// loggedMetadataKey reports whether a metadata key's changes belong in the change log.
func loggedMetadataKey(k string) bool { return !slices.Contains(unloggedMetadataKeys, k) }

// WireMetadata is m without the credential keys, for any response that serves
// an asset's metadata. m itself is not changed.
func WireMetadata(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	for _, k := range CredentialMetadataKeys {
		delete(out, k)
	}
	return out
}

// BlastUnwalkableError is ErrBlastUnwalkable with the seed type and why the
// graph cannot walk it. Its message is the reason a caller shows a person.
type BlastUnwalkableError struct {
	Type string
	Why  string
}

func (e *BlastUnwalkableError) Error() string {
	return e.Reason() + "; blast radius is unmeasured"
}

// Reason is why the radius is unmeasured, in plain words and without the
// "unmeasured" verdict: every caller that shows it already says the radius is
// unmeasured. Why is a whole clause that names the type itself.
func (e *BlastUnwalkableError) Reason() string { return e.Why }

func (e *BlastUnwalkableError) Unwrap() error { return ErrBlastUnwalkable }

// BlastUnwalkable returns the unwalkable error for a seed of this type and id,
// or nil when the graph walks it. An account root principal is named as such,
// not by its walkable row type.
func BlastUnwalkable(assetType, id string) error {
	if why := graphschema.AccountRootReason(id); why != "" {
		return &BlastUnwalkableError{Type: "an account root user", Why: why}
	}
	if why := graphschema.BlastUnwalkedReason(assetType); why != "" {
		return &BlastUnwalkableError{Type: assetType, Why: why}
	}
	return nil
}

// BlastOnlySentinelsWhy is why a walk that reached only sentinels is unmeasured.
const BlastOnlySentinelsWhy = "it connects only to placeholders (the internet, every secret, a data class), so what it reaches is not recorded"

// BlastOnlySentinels is the unwalkable error for a walk that reached nothing
// but sentinels (the internet, the wildcard secret, a data class): its count
// of 0 would read as "touches nothing" while what it reaches is not modelled.
func BlastOnlySentinels(assetType string) error {
	return &BlastUnwalkableError{Type: assetType, Why: BlastOnlySentinelsWhy}
}

// BlastUnwalkableReason returns the person-facing reason carried by an
// unwalkable-seed error, or "" when err is not one.
func BlastUnwalkableReason(err error) string {
	var ue *BlastUnwalkableError
	if errors.As(err, &ue) {
		return ue.Reason()
	}
	return ""
}
