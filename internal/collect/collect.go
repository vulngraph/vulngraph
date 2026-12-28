// Package collect defines the Collector contract that each provider implements
// and the registry the sync job uses to find the right collector for a
// connector. Collectors are pure producers: given a decrypted config they
// return assets and edges, and never touch storage themselves.
package collect

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ErrPermanent marks a collect failure that retrying cannot fix — e.g. the hub
// identity is not trusted by the account's role, so every attempt fails
// identically. The sync worker cancels such a job instead of retrying it, so
// one unreachable connector never starves the shared worker pool.
var ErrPermanent = errors.New("collect: permanent failure")

// TerminalAsset identifies a resource with an explicitly observed terminal lifecycle state.
type TerminalAsset struct {
	ID        string
	AssetType string
	Region    string
	// ReplacedBy, on a Superseded id, are the ids the same resource is now
	// emitted under, so the sync carries the old id's findings' suppressions
	// and alert episodes to the new ones. Empty when the collector does not
	// know them.
	ReplacedBy []string
}

// OCITerminalStates names, per Oracle asset type, the lifecycle state in which
// Oracle reports the resource gone for good. Only such a listing is positive
// proof of deletion; absence and permission denial are not. A type that is not
// here (buckets, IAM users) is never retired by proof.
var OCITerminalStates = map[string]string{
	"oci_instance":               "TERMINATED",
	"oci_oke_cluster":            "DELETED",
	"oci_block_volume":           "TERMINATED",
	"oci_boot_volume":            "TERMINATED",
	"oci_file_system":            "DELETED",
	"oci_subnet":                 "TERMINATED",
	"oci_security_list":          "TERMINATED",
	"oci_network_security_group": "TERMINATED",
	"oci_kms_key":                "DELETED",
}

// Result is what a collector discovered in one run. Findings carries provider-
// native findings (e.g. AWS GuardDuty, GCP SCC) that the provider already
// computed — distinct from the CSPM findings the sync worker derives from
// Assets via the check registry. The sync worker records both.
type Result struct {
	// OCITerminal records only resources Oracle itself lists in the final
	// lifecycle state OCITerminalStates names for their type, from successfully
	// paginated families. A missing resource never enters it.
	OCITerminal []TerminalAsset
	// Superseded are ids a collector proved name nothing any more because the
	// resource is now emitted under another id (a Route 53 record set's id
	// gained its set identifier). Like OCITerminal it is a proof, not an
	// absence, so the sync worker retires each stored one even on a partial
	// sweep (internal/jobs supersededIDs).
	Superseded []TerminalAsset
	Assets     []asset.Asset
	Edges      []asset.Edge
	Findings   []finding.Finding

	// Partial reports that collection was incomplete this sweep — a best-effort
	// collector was skipped on error, or a paginated listing returned early.
	// When true, absence of an asset from Assets does NOT mean it was deleted,
	// so the sync worker skips deletion reconciliation (hash pruning and finding
	// auto-resolution): otherwise a transient API error would wrongly resolve
	// live findings and churn asset hashes.
	//
	// Partial is a single aggregate boolean per connector and remains the outer
	// gate: one flaky best-effort family still blocks deletion reconciliation
	// for the whole connector. CompletedEnumerations does not lift that gate;
	// inside a non-partial sweep it narrows deletion to the (region, type)
	// pairs a scope proved complete.
	Partial bool

	// PartialReasons says, in words for the connector's owner, what the
	// collector could not read when it set Partial: a permission the connector
	// lacks, a read budget, a rate limit. Sync records them as the connector's
	// note beside an OK status. Set only together with Partial, and only to
	// explain it.
	PartialReasons []string

	// BudgetOnly reports that a budget alone explains Partial: the
	// collection's time budget (or a share of it), a per-sweep read budget or
	// the provider's rate limit ran out, or (AWS) regions could not be reached
	// from the collector's network. The scopes in ReadScopes were read in
	// full, and the unread ones lead the next sweep. A collector sets it only
	// where it sees every cause it set Partial for; false, the zero value, is
	// "not known to be a budget" and the connector shows as partial.
	BudgetOnly bool

	// UnreadScopes names the scopes (AWS: regions and "global services") the
	// collector did not fully read: a collection deadline stopped it, (AWS)
	// credentials could not be obtained, or the scope's endpoints could not be
	// reached from the collector's network (UnreachableScopes). A scope read
	// in part for a permission gap is not here. Set only together with
	// Partial, and only to explain it: sync records the count and names on the
	// connector so an operator can tell a slow account from a permission gap.
	UnreadScopes []string

	// UnreachableScopes are the UnreadScopes left unread because their
	// endpoints could not be reached; PartialReasons explains them, so the
	// budget note, which explains a deadline, leaves them out.
	UnreachableScopes []string

	// UnreachableReasons identifies the PartialReasons attributable solely to
	// the unreachable scopes, so other budget failures cannot be hidden by a gap.
	UnreachableReasons []string

	// ReadScopes names the scopes this sweep read: the collection deadline did
	// not cut them off (a scope whose calls failed for any other reason still
	// counts), plus a scope it cut that led the sweep, which had the whole
	// budget and would otherwise lead every sweep. Sync stamps them as read
	// now and hands every scope's last read back through ScopeReadsConfigKey,
	// so the next sweep reads the least recently read scopes first. A
	// scheduling order only: completeness is UnreadScopes and
	// CompletedEnumerations.
	ReadScopes []string

	// ScopeDurations is the wall clock each scope took to collect (AWS: per
	// region, plus "global services"), for the sync's one timing summary line.
	ScopeDurations map[string]time.Duration

	// CompletedEnumerations lists the scopes whose enumeration this sweep can
	// PROVE was complete: every page was read and no error was swallowed, so
	// absence of a resource of one of those types from that scope is evidence
	// of deletion rather than of a listing that stopped early.
	//
	// A scope MUST be declared here only next to the error handling that makes
	// the claim true (aws.complete beside aws.skip, gcp.noteComplete beside
	// gcp.bestEffort). It is consumed by sync deletion reconciliation
	// (internal/jobs findDeletedAssets → applyDeletions, which prunes hashes,
	// records asset_deletions and resolves findings as resource-gone) and by
	// GuardDuty finding closure (reconcileGuardDutyFindings). For asset
	// deletion it narrows what a sweep may delete to the scopes read in full;
	// on a partial sweep only a forget.Family.PartialSweepSafe scope (an AWS
	// region's listing) retires anything. GuardDuty closure runs on any sweep without
	// an error, partial or not, and there a completed region scope alone
	// authorizes closing that region's unreturned findings.
	CompletedEnumerations []ScopeEnumeration

	// CompleteEdgeSets names sources whose outgoing edges of one type in Edges
	// are everything that source has this sweep (MarkEdgeSetComplete). The
	// sync worker retires any stored edge of that source and type the set
	// leaves out, so a superseded edge (an ECS service's image from a previous
	// deployment) stops reading as current instead of lingering for the edge
	// freshness window.
	CompleteEdgeSets []EdgeSet

	// ProvenCapabilities lists capabilities THIS sweep proved by a successful
	// privileged call — e.g. AWS Identity Center's "sso_admin", proven the
	// moment ListPermissionSets succeeds (internal/collect/aws/identitycenter.go).
	// A plain string, not internal/app/connector.ProvenCapability: the collect
	// package must stay decoupled from app domains; internal/jobs/sync.go is
	// the seam that converts between the two and persists proof into
	// connector_proven_capabilities, where it is monotonic —
	// nothing here un-proves a capability once it reaches storage.
	ProvenCapabilities []string

	// ClosedFindings are provider-native findings the provider itself reports
	// closed this sweep (a GHAS alert fixed, dismissed or resolved on GitHub).
	// Unlike absence from a listing, each one is positive evidence about one
	// finding, so it needs no completeness claim: the sync worker resolves the
	// matching stored finding with the closure's reason
	// (internal/jobs/sync_provider.go reconcileProviderClosures).
	ClosedFindings []FindingClosure

	// UndecidedFindings are the IDs of findings their producer could neither
	// raise nor clear this sweep: an IaC check that could not evaluate the
	// declaration. The lifecycle treats them as observed, so a stored finding
	// among them is not closed on the strength of a check that went unknown.
	UndecidedFindings []string

	// NotOffered are the reads a sweep did not make because the provider does
	// not offer them where it looked (AWS: a service, or one listing of one,
	// that does not exist in a region). Not applicable, neither a gap nor a
	// clean read: they leave the sweep whole, and nothing in them is marked
	// complete. Sync stores them on the connector, which shows them as N/A.
	NotOffered []NotOffered
}

// NotOffered is one read a provider does not offer in one scope.
type NotOffered struct {
	Scope string // AWS: the region
	What  string // the service or listing, e.g. "sagemaker notebooks"
}

// FindingClosure is a provider's report that one of its findings is closed.
// ID is the finding id the open alert was recorded under; Reason maps the
// provider's state onto the resolution taxonomy; Note is the provider's own
// words for it ("dismissed on GitHub: false positive"), recorded beside the
// coarse reason so a human can see why.
type FindingClosure struct {
	ID     string
	Source string
	Reason finding.ResolutionReason
	Note   string
}

// ProvenCapabilitiesConfigKey is the cfg key internal/jobs/sync.go populates
// before calling Collector.Collect, carrying the comma-separated set of
// capabilities already proven for this connector in a PRIOR sweep (from
// connector_proven_capabilities). A collector consults it instead of
// re-deriving proof from data this sweep may not have collected, so a
// transient gap in this sweep's own evidence can't cost a connector its
// already-earned proof.
const ProvenCapabilitiesConfigKey = "proven_capabilities"

// ConnectorIDConfigKey is the cfg key internal/jobs/sync.go sets to the id of
// the connector being collected, for a collector that keeps state between
// sweeps keyed by connector. Absent when Collect is called outside a sync.
const ConnectorIDConfigKey = "connector_id"

// AccountNameConfigKey is the cfg key internal/jobs/sync.go sets to the name
// the connector's own cloud account goes by (an AWS Organizations account
// name, or the connector's name), for the account anchor. Absent when there
// is none: the anchor is then named by the account id.
const AccountNameConfigKey = "account_name"

// ScopeReadsConfigKey is the cfg key internal/jobs/sync.go sets to when each
// of the connector's scopes was last read in full (Result.ReadScopes), in
// EncodeScopeReads form. A scope absent from it was never read in full.
// Absent outside a sync.
const ScopeReadsConfigKey = "scope_reads"

// PriorityScopesConfigKey is the cfg key internal/jobs/sync.go sets to the
// scopes a change probe found written, comma-separated: a collector that
// orders its scopes reads these first, so the change is read before the
// collection budget can run out. Absent when no probe asked for the sync.
const PriorityScopesConfigKey = "priority_scopes"

// EncodeScopeReads renders scope read times for ScopeReadsConfigKey as
// "scope=unixnano" pairs joined by commas, sorted by scope.
func EncodeScopeReads(reads map[string]time.Time) string {
	pairs := make([]string, 0, len(reads))
	for _, scope := range slices.Sorted(maps.Keys(reads)) {
		pairs = append(pairs, scope+"="+strconv.FormatInt(reads[scope].UnixNano(), 10))
	}
	return strings.Join(pairs, ",")
}

// DecodeScopeReads parses EncodeScopeReads' form. A malformed pair is left
// out, so that scope reads as never read in full and goes first.
func DecodeScopeReads(s string) map[string]time.Time {
	out := map[string]time.Time{}
	for pair := range strings.SplitSeq(s, ",") {
		scope, ns, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(ns, 10, 64)
		if err != nil {
			continue
		}
		out[scope] = time.Unix(0, n)
	}
	return out
}

// ScopeEnumeration is one proven-complete listing: the collector read every
// page of Types within Scope and swallowed no error, and Count is what it
// found.
//
// Scope is a stable per-collector key naming the API surface the listing came
// from — "eu-west-1/ec2:instances", "global/compute.instances" — so the same
// scope means the same thing across sweeps and can be compared over time. It
// is NOT a display string: a watermark gauge is keyed on it, so renaming a
// scope silently starts a new series and loses the history that says a scope
// has not completed in weeks.
//
// Types are asset.Asset.Type values, because that is the granularity a
// deletion decision is made at. A scope that enumerates several types (one
// DescribeX call producing two asset types) lists all of them; a type
// enumerated by several scopes (EC2 instances, one scope per region) needs
// EVERY such scope complete before the type as a whole is fully enumerated.
type ScopeEnumeration struct {
	Scope string
	Types []string
	Count int
	// Account is the cloud account the listing read (MarkCompleteFor), empty
	// for a claim with no account. An account-scoped claim covers only stored
	// rows of that account: a connector repointed at another account, or one
	// account of an organization connector, proves nothing about the others.
	Account string
}

// EdgeSet is one source's complete set of outgoing edges of one type.
type EdgeSet struct {
	SrcID    string
	EdgeType string
}

// MarkEdgeSetComplete records that this sweep's Edges hold every edgeType edge
// srcID has, so any stored one not among them is superseded. Like
// MarkComplete, call it only next to the error handling that makes it true:
// the listing behind the edges read every page, and nothing it returned was
// left out. A claim with no source or type is dropped.
func (r *Result) MarkEdgeSetComplete(srcID, edgeType string) {
	if srcID == "" || edgeType == "" {
		return
	}
	r.CompleteEdgeSets = append(r.CompleteEdgeSets, EdgeSet{SrcID: srcID, EdgeType: edgeType})
}

// GuardDutyFindingsFamily is the scope family ("<region>/guardduty:findings")
// an AWS sweep declares complete when it listed every ACTIVE GuardDuty finding
// in a region; GuardDutyFindingType is its type label. A finding listing, not
// an asset enumeration — forget never treats it as enforceable — and the sync
// worker reads it to close stored GuardDuty findings the provider no longer
// lists (internal/jobs/sync_provider.go). Exported because the collector and
// the sync worker must agree on it and neither imports the other.
const (
	GuardDutyFindingsFamily = "guardduty:findings"
	GuardDutyFindingType    = "guardduty_finding"
)

// DefenderAlertsFamily is the scope family ("<subscription>/defender:alerts")
// an Azure sweep declares complete when it read every Defender for Cloud alert
// in the subscription; DefenderAlertType is its type label. Like the GuardDuty
// family it is a finding listing, never an asset enumeration: the sync worker
// reads it to close stored Defender findings the listing no longer returns.
const (
	DefenderAlertsFamily = "defender:alerts"
	DefenderAlertType    = "defender_alert"
)

// IaCFindingsFamily is the scope family the GitHub collector declares
// complete, per repository and per IaC source ("<repository>/github:iac-
// findings/<source>", the source one of IaCSources), when it read and judged
// every file of that source on the default branch, so the IaC findings of that
// source it emitted are everything the scan finds there; IaCFindingType is its
// type label. Like the GuardDuty family it is a finding listing, never an
// asset enumeration: forget does not list it, and the sync worker reads it only
// to close stored IaC findings the scan no longer raises
// (internal/jobs/sync_iac.go). The finding's iac_source metadata names its
// source; one without it is a Terraform finding from before sources existed.
const (
	IaCFindingsFamily = "github:iac-findings"
	IaCFindingType    = "iac_finding"
)

// IaCSources are the IaC sources claimed separately, so a templated manifest
// does not keep a fixed Terraform finding open.
var IaCSources = []string{"terraform", "kubernetes", "dockerfile"}

// IaCSourceKey is the finding metadata key naming the IaC source.
const IaCSourceKey = "iac_source"

// MarkComplete records a proven-complete enumeration. It and MarkCompleteFor
// are the ONLY writers of Result.CompletedEnumerations — a hand-rolled append bypasses the validation
// below, and an invalid completeness claim is the single input the deletion
// reconciliation acts on to delete real inventory. Enforced by
// TestCompletedEnumerationsHaveASingleWriter.
//
// A claim with no scope, no types, or a negative count is dropped rather than
// recorded: it cannot be attributed to anything, and an unattributable claim
// must not read as coverage.
//
// CompletedEnumerations is consumed today by sync deletion reconciliation
// (internal/jobs/sync.go → findDeletedAssets/applyDeletions, which prune
// hashes, record asset_deletions and resolve findings as resource-gone) and by
// GuardDuty finding closure (sync_provider.go reconcileGuardDutyFindings).
// That path enforces only the absolute per-sweep cap (sync_deletion_scope.go
// deletionCap). The relative cap, consecutive-sweep confirmation and
// enumeration-shrink refusals live in forget.Decide but do not gate it.
func (r *Result) MarkComplete(scope string, types []string, n int) {
	r.MarkCompleteFor("", scope, types, n)
}

// MarkCompleteFor is MarkComplete for a listing of one cloud account. With
// MarkComplete it is the ONLY writer of Result.CompletedEnumerations, and the
// same validation applies.
func (r *Result) MarkCompleteFor(account, scope string, types []string, n int) {
	if scope == "" || len(types) == 0 || n < 0 {
		return
	}
	for _, t := range types {
		if t == "" {
			return
		}
	}
	r.CompletedEnumerations = append(r.CompletedEnumerations, ScopeEnumeration{
		Scope: scope, Types: types, Count: n, Account: account,
	})
}

// DropCompleteIn removes every claim matching one of scopes — either an exact
// "<scope>/<family>" claim or every claim under "<scope>/" when a split sweep's
// scope went unread (ADR 117). It only removes, so it cannot record an
// unvalidated claim; with MarkCompleteFor it is the only writer of
// CompletedEnumerations.
func (r *Result) DropCompleteIn(scopes []string) {
	r.CompletedEnumerations = slices.DeleteFunc(r.CompletedEnumerations, func(se ScopeEnumeration) bool {
		return slices.ContainsFunc(scopes, func(s string) bool { return se.Scope == s || strings.HasPrefix(se.Scope, s+"/") })
	})
}

// MarkCapabilityProven records that this sweep proved capability by a
// successful privileged call (mirrors MarkComplete's shape for
// CompletedEnumerations). It is a per-sweep claim only — internal/jobs/sync.go
// is what persists it into connector_proven_capabilities, where it becomes
// permanent (proof is monotonic). Calling this more than
// once with the same capability is harmless: the caller dedupes, and the
// persistence layer's ON CONFLICT DO NOTHING would anyway.
//
// An empty capability is dropped rather than recorded, same reasoning as
// MarkComplete's empty-scope guard: it cannot be attributed to anything.
func (r *Result) MarkCapabilityProven(capability string) {
	if capability == "" {
		return
	}
	for _, c := range r.ProvenCapabilities {
		if c == capability {
			return
		}
	}
	r.ProvenCapabilities = append(r.ProvenCapabilities, capability)
}

// Collector pulls the current inventory for one connector. cfg is the
// connector's decrypted config (provider-specific keys).
type Collector interface {
	Collect(ctx context.Context, cfg map[string]string) (Result, error)
}

// FindingStreamer is a Collector that hands its findings to the caller in
// batches instead of returning them in Result.Findings, so they never exist as
// one slice. Implement it when a collector can return more findings than the
// sync worker records in one chunk (internal/jobs findingRecordChunk): a
// connector's findings are most of what its sync holds in memory.
//
// The contract of CollectStream:
//   - emit receives the findings in batches of any size and in any order. It is
//     called from one goroutine at a time.
//   - A batch belongs to emit once it is passed: the collector must not read,
//     retain or reuse it after emit returns (the sync worker zeroes it).
//   - An error from emit stops the collection and is returned. Findings emitted
//     before it are already stored, so a collector must not swallow it.
//   - The returned Result carries everything else exactly as from Collect, and
//     its Findings must be empty.
//
// Findings reach storage before the collector's error and Result.Partial are
// known. A streaming collector therefore relies on the same rule as any other:
// nothing is resolved for its absence unless the collection returned no error
// and proved the listing complete.
//
// Collect must still work, because not every caller streams (the scan command),
// and must produce the same findings: implement it with CollectAll.
type FindingStreamer interface {
	Collector
	CollectStream(ctx context.Context, cfg map[string]string, emit func([]finding.Finding) error) (Result, error)
}

// CollectAll is Collect for a FindingStreamer: it gathers every streamed batch
// into Result.Findings, ahead of any the collector returned there regardless.
func CollectAll(ctx context.Context, s FindingStreamer, cfg map[string]string) (Result, error) {
	var found []finding.Finding
	res, err := s.CollectStream(ctx, cfg, func(batch []finding.Finding) error {
		found = append(found, batch...)
		return nil
	})
	res.Findings = append(found, res.Findings...)
	return res, err
}

// Registry maps a connector type to its collector. A type with no registered
// collector cannot sync yet — the sync job reports that explicitly rather than
// failing silently.
type Registry struct {
	byType map[connector.Type]Collector
}

func NewRegistry() *Registry {
	return &Registry{byType: map[connector.Type]Collector{}}
}

func (r *Registry) Register(t connector.Type, c Collector) {
	r.byType[t] = c
}

// For returns the collector for a connector type, or an error naming the type
// if none is registered.
func (r *Registry) For(t connector.Type) (Collector, error) {
	c, ok := r.byType[t]
	if !ok {
		return nil, fmt.Errorf("collect: no collector registered for type %q", t)
	}
	return c, nil
}
