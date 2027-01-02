// Package connector owns the configured cloud, source and identity connections
// (aws, aws_org, gcp, github, kubernetes, azure, okta, google_workspace, demo) that
// collectors sync from. Config is encrypted at rest. Get returns it decrypted
// to in-process callers (collectors, executor, webhook, live tools); List
// never returns it.
package connector

import (
	"errors"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/diskscan"
)

type Type string

const (
	TypeAWS             Type = "aws"
	TypeAWSOrg          Type = "aws_org" // an AWS Organization: discovers accounts, manages one aws child each (ADR 091)
	TypeGCPOrg          Type = "gcp_org"
	TypeAzureTenant     Type = "azure_tenant"
	TypeGCP             Type = "gcp"
	TypeGitHub          Type = "github"
	TypeKubernetes      Type = "kubernetes"
	TypeAzure           Type = "azure"
	TypeOCI             Type = "oci"
	TypeCloudflare      Type = "cloudflare"
	TypeOkta            Type = "okta"             // Okta identity provider — human identities
	TypeGoogleWorkspace Type = "google_workspace" // Google Workspace Admin SDK — human identities
	TypeDemo            Type = "demo"             // Acme, a fictional AWS account: no credentials, no cloud calls; disk scanning reads a bundled disk image
)

func (t Type) Valid() bool {
	return t == TypeAWS || t == TypeAWSOrg || t == TypeGCPOrg || t == TypeAzureTenant || t == TypeGCP || t == TypeGitHub || t == TypeKubernetes ||
		t == TypeOCI || t == TypeCloudflare || t == TypeAzure || t == TypeOkta || t == TypeGoogleWorkspace || t == TypeDemo
}

func (t Type) IsOrg() bool { return t == TypeAWSOrg || t == TypeGCPOrg || t == TypeAzureTenant }

func (t Type) ChildType() Type {
	switch t {
	case TypeAWSOrg:
		return TypeAWS
	case TypeGCPOrg:
		return TypeGCP
	case TypeAzureTenant:
		return TypeAzure
	default:
		return ""
	}
}

// requiredKeys lists the Config keys each provider must supply. Validation is
// presence-only here; collectors interpret the values.
//
// AWS and GCP connectors prefer a role/project *reference* that the workload
// identity authenticates. Connectors may still hold secrets: the GitHub App key,
// AWS static access keys (a migration path), the Okta API token, the Workspace
// SA JSON, and Azure SP client secrets.
var requiredKeys = map[Type][]string{
	// AWS accepts either OIDC role assumption (role_arn) or static credentials
	// (aws_access_key_id) as a migration path from an existing asset-inventory
	// tool. region is always needed.
	TypeAWS:         {"region"},
	TypeOCI:         {"tenancy_id", "compartment_id", "region", "namespace", "user_id", "fingerprint", "private_key_pem"},
	TypeCloudflare:  {"account_id", "api_token"},
	TypeAWSOrg:      {OrgKeyManagementRoleARN, OrgKeyExternalID},
	TypeGCPOrg:      {GCPOrgKeyParent},
	TypeAzureTenant: {AzureKeyTenantID},
	TypeGCP:         {"project_id"},
	TypeGitHub:      {"app_id", "installation_id", "private_key_pem"},
	TypeKubernetes:  {}, // in-cluster auth — no config keys required
	// Azure: subscription_id scopes the sync; tenant_id is required when using
	// Service Principal auth (client_id + client_secret). For Workload Identity
	// (production target) only subscription_id is needed — ADC resolves the tenant.
	TypeAzure: {"subscription_id"},
	// Identity providers — human identity graph
	TypeOkta:            {"domain", "api_token"},                 // domain = org.okta.com, api_token = SSWS token
	TypeGoogleWorkspace: {"service_account_json", "admin_email"}, // SA with domain-wide delegation
	TypeDemo:            {},                                      // bundled sample data — no config keys required
}

// oneOfKeys lists groups where at least one key in each group must be present
// (in addition to requiredKeys). AWS must carry a credential reference — either
// a role to assume or a static access key — otherwise every sync fails in the
// collector's baseConfig despite passing presence-only validation.
var oneOfKeys = map[Type][][]string{
	TypeAWS: {{"role_arn", "aws_access_key_id"}},
	// A Cloudflare connector reads either one zone or, with discovery_mode set,
	// every zone of the account; the collector rejects both together.
	TypeCloudflare: {{"zone_id", "discovery_mode"}},
}

// Optional AWS keys (presence-only, not validated here):
//   - readonly_role_arn / readonly_external_id: a ViewOnlyAccess/SecurityAudit
//     role the live chat/verify path assumes instead of role_arn, so that path's
//     IAM ceiling is read-only. The collector always uses role_arn.

type SyncStatus string

const (
	SyncPending SyncStatus = "pending"
	SyncOK      SyncStatus = "ok"
	SyncError   SyncStatus = "error"
	// SyncInterrupted is a sync the worker's own shutdown cut off (a deploy or
	// a restart), recorded from ErrSyncInterrupted. It is not a success:
	// last_success_at stays where it was. It never replaces a real error,
	// and a second interruption in a row, or any later one, is stored as
	// SyncError with InterruptedRepeatedly leading its text
	// (SetConnectorSyncResult), so a worker that never stays up long enough to
	// finish a sync surfaces and stays surfaced.
	SyncInterrupted SyncStatus = "interrupted"
)

// InterruptedRepeatedly leads the sync_error of a connector whose syncs keep
// being cut off by worker shutdowns. The SQL in SetConnectorSyncResult writes
// and matches the same text.
const InterruptedRepeatedly = "interrupted by worker shutdowns in a row"

// LastFinishedNote joins an interrupted sync's text to the note the last
// finished sync left (a partial sync's reason), which the interruption keeps,
// as it keeps the partial streak and cause. The SQL in SetConnectorSyncResult
// writes and matches the same text.
const LastFinishedNote = "; the last finished sync noted: "

// ErrSyncInterrupted marks a sync run the worker's shutdown cut off, so the
// connector records it as interrupted rather than failed.
var ErrSyncInterrupted = errors.New("connector: sync interrupted by a worker shutdown")

// Mode describes what the connector's cloud credentials permit.
// Connectors start read_only (safe default); an admin explicitly upgrades
// to read_write once the IAM role/credentials have been granted write permissions.
type Mode string

const (
	ModeReadOnly  Mode = "read_only"
	ModeReadWrite Mode = "read_write"
)

func (m Mode) Valid() bool { return m == ModeReadOnly || m == ModeReadWrite }

// Connector is one configured source. Config holds provider-specific
// credentials/settings and is never serialized to API responses.
type Connector struct {
	inventoryScope string // Kubernetes create-time reservation, in the same transaction as the connector

	ID           string
	Type         Type
	Name         string
	Config       map[string]string
	Enabled      bool
	EventSource  string // "" = schedule-only
	SyncStatus   SyncStatus
	SyncError    string
	LastSyncedAt *time.Time // last sync ATTEMPT (success or failure)
	// LastSuccessAt is the last sync that completed without error. Distinct from
	// LastSyncedAt so a connector that runs on schedule but errors every time is
	// still detected as stale. Nil until the first success.
	LastSuccessAt *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time

	// Mode controls whether this connector can execute cloud mutations.
	// read_only (default) — collector-only, no write API calls permitted.
	// read_write — executor actions (SG rule removal, IAM key rotation, etc.) are allowed.
	// An admin explicitly sets this once the IAM role/credentials have write permissions.
	Mode Mode

	// SyncFingerprint is the combined content hash of all assets the connector
	// returned on its last successful sweep. If it matches the freshly
	// collected assets' fingerprint, redundant checks/enrichment can be skipped.
	// Fresh collected observations and edges are still written for liveness.
	SyncFingerprint string

	// SyncStreak counts consecutive clean, complete, non-backfill syncs — the
	// existing SyncFingerprint matched, the collection wasn't Partial, and no
	// check-registry backfill was pending. EnqueueWorker uses it to back off
	// how often a genuinely quiet connector is re-swept (see
	// internal/jobs/enqueue.go's backoffInterval); a real change, a partial
	// collection, or an outright failure resets it to 0. This exact gap
	// ("Level 3 — skip collection itself for quiet connectors") was
	// deferred as a bigger lift requiring provider change feeds; this is
	// the smaller middle path using only the fingerprint signal already
	// computed, no new AWS integration.
	SyncStreak int32

	// DiskScanMode is the connector's opt-in to agentless VM disk scanning;
	// the zero value is off.
	DiskScanMode diskscan.DiskScanMode
	// DiskScanEnabledBy and DiskScanEnabledAt say who last enabled it and when;
	// empty and nil while off.
	DiskScanEnabledBy string
	DiskScanEnabledAt *time.Time

	// PartialStreak counts consecutive syncs whose collection was Partial
	// (some best-effort collector — e.g. one AWS global service — skipped a
	// permission gap, throttle, or deadline). Reset to 0 the moment one sync
	// completes non-Partial. Deliberately independent of LastSuccessAt, which
	// advances on any sync with runErr == nil regardless of Partial — that gap
	// let a connector go weeks without once completing its global-services
	// phase while Stale() kept reading it as healthy. See PartiallyStale.
	PartialStreak int32

	// PartialCause is why the last sync finished partial when a budget alone
	// explains it (PartialCauseBudget, PartialCauseUnreachable,
	// PartialCauseBacklog); "" when the sync was complete, failed, or partial
	// for anything else.
	PartialCause PartialCause

	// ExcludedRegions and UnreachableRegions are the AWS regions the last
	// successful sync left out as a known coverage gap, not a partial sync:
	// the regions an admin excluded (ConfigKeyExcludedRegions) and the regions
	// excluded as unreachable (unreachable from the
	// collector's network on every sync for more than DefaultStaleAfter, see
	// connector_unreachable_scopes). Whatever reads the connector as covering its
	// cloud must name them, never present the cloud as wholly read.
	ExcludedRegions    []string
	UnreachableRegions []string
	// NotOffered are the reads the collector found not offered where it
	// looked (AWS: a service, or one listing of one, that a region does not
	// run): not applicable, neither a coverage gap nor a clean read. Sorted.
	NotOffered []NotOffered
	// Environment is the operator's environment declaration for this
	// connector's assets (EnvironmentDeclaration).
	Environment EnvironmentDeclaration
	// InheritedEnvironment is an aws_org child's organization connector's
	// declaration, set by Get only; the child's own Environment wins.
	InheritedEnvironment EnvironmentDeclaration
}

// ScopeRead is when one of a connector's collection scopes (an AWS region,
// "global services", a GitHub repository) was last read in full.
type ScopeRead struct {
	Scope  string
	ReadAt time.Time
}

// ScopeReads is a connector's oldest scope reads (at most
// MaxListedScopeReads), and Total, how many scopes it has read in full.
type ScopeReads struct {
	Oldest []ScopeRead
	Total  int
}

// MaxListedScopeReads bounds the scope reads the connector list carries per
// connector: the parts read longest ago, which are the ones a person checks.
const MaxListedScopeReads = 50

// PartialCause says that a budget alone explains a partial sync, so it is
// progress the next sync continues, not a gap a person must close.
type PartialCause string

const (
	// PartialCauseBudget: the collection's time budget, a per-sweep read budget
	// or the provider's rate limit ran out; the sync read some scopes in full,
	// and every scope it left unread was read in full within DefaultStaleAfter
	// (or the connector is younger than that).
	PartialCauseBudget PartialCause = "budget"
	// PartialCauseUnreachable: as budget, with (AWS) regions whose endpoints
	// the collector's network could not reach among the unread scopes.
	PartialCauseUnreachable PartialCause = "unreachable"
	// PartialCauseBacklog: a budget alone cut the sync, which read some scopes
	// in full, but a scope it left unread has not been read in full within
	// DefaultStaleAfter (or ever, on an older connector): an installation too
	// large for one budget that successive sweeps read, least recently read
	// first. The connector stays partial, since coverage is behind, but the
	// remedy is more sweeps, not a fix.
	PartialCauseBacklog PartialCause = "backlog"
)

// Budget reports whether the cause is a budget (or an unreachable region),
// the only causes a partial sync reads as in progress for. PartialCauseBacklog
// is not: coverage is behind the staleness window, so it stays partial.
func (p PartialCause) Budget() bool {
	return p == PartialCauseBudget || p == PartialCauseUnreachable
}

// NotOffered is one read a connector's collector found not offered in one
// region (Connector.NotOffered).
type NotOffered struct {
	Region string
	What   string // the service or listing, e.g. "sagemaker models"
}

// DefaultStaleAfter is how long an enabled connector may go without any sync
// before it is considered stale. Generous enough (24h) never to false-flag the
// 2h reconciliation cadence, tight enough to surface a collector that has
// silently stopped syncing long before its assets age toward the 180d TTL.
const DefaultStaleAfter = 24 * time.Hour

// Stale reports whether an enabled connector has gone too long without a
// SUCCESSFUL sync (or has never succeeded) — the signal that a collector has
// silently stopped working. Measuring against last success (not last attempt)
// means a connector that keeps running but erroring every time is still flagged;
// last-attempt tracking would mask it because the attempt timestamp keeps moving.
// Disabled connectors are never stale. Falls back to created_at until the first
// successful sync stamps last_success_at.
func (c Connector) Stale(now time.Time, after time.Duration) bool {
	if !c.Enabled {
		return false
	}
	if c.LastSuccessAt == nil {
		return now.Sub(c.CreatedAt) > after
	}
	return now.Sub(*c.LastSuccessAt) > after
}

// DefaultPartialStreakThreshold is how many consecutive Partial syncs an
// enabled connector may have before PartiallyStale flags it. 3 tolerates an
// occasional transient skip (a throttle, one bad zone) while still catching
// the sustained case — a permission gap or a phase that structurally never
// finishes in budget — well before Stale()'s 24h would, since Stale() cannot
// see a Partial sync at all: it reads a run with runErr == nil as healthy
// regardless of what it skipped.
const DefaultPartialStreakThreshold = 3

// PartiallyStale reports whether an enabled connector has racked up enough
// consecutive Partial syncs to be considered unhealthy, independent of
// LastSuccessAt — which keeps advancing on every Partial-but-runErr-nil sync
// and so cannot see this failure mode at all. Disabled connectors are never
// flagged, matching Stale.
func (c Connector) PartiallyStale(threshold int32) bool {
	return c.Enabled && c.PartialStreak >= threshold
}

// Health is the one definition of a synced connector, shared by the REST
// response (and so the connectors page and Home), list_connectors and the
// estate overview. sync_status stays SyncOK for a stale connector and for one
// whose sync finished Partial, so SyncOK alone is not "synced".
type Health string

const (
	HealthOK Health = "ok"
	// HealthInProgress is a sync that finished partial only because a budget
	// ran out (PartialCause.Budget): what it read is current and the next sync
	// continues with the rest.
	HealthInProgress Health = "in_progress"
	// HealthPartial is a sync that left something unread for any other
	// reason: a permission gap, a failed read, or a cause nobody classified.
	HealthPartial Health = "partial"
	HealthStale   Health = "stale"
	HealthPending Health = "pending"
	HealthError   Health = "error"
	// HealthInterrupted is a sync the worker's shutdown cut off: not failing,
	// not synced, retried by the next sweep (SyncInterrupted).
	HealthInterrupted Health = "interrupted"
	// HealthDisabled is a connector an admin turned off: it is not synced and
	// not failing, so it counts in no health bucket.
	HealthDisabled Health = "disabled"
)

// Healths is every Health value, for a tally that must give each one a
// bucket. TestHealthsListsEveryHealth keeps it complete.
var Healths = []Health{HealthOK, HealthInProgress, HealthPartial, HealthStale, HealthPending, HealthError, HealthInterrupted, HealthDisabled}

// Health classifies the connector. A note beside SyncOK is the partial-sync
// note (a skipped region, a missing permission), so it is partial even before
// the streak reaches PartiallyStale; in progress only when the last sync
// recorded a budget as its whole cause. Disabled, an error, pending and stale
// outrank both, so in progress never hides a sync that stopped working.
// Interrupted ranks below stale: interruptions that keep the last success
// older than DefaultStaleAfter read stale.
func (c Connector) Health(now time.Time) Health {
	switch {
	case !c.Enabled:
		return HealthDisabled
	case c.SyncStatus == SyncError:
		return HealthError
	case c.SyncStatus == SyncPending:
		return HealthPending
	case c.Stale(now, DefaultStaleAfter):
		return HealthStale
	case c.SyncStatus == SyncInterrupted:
		return HealthInterrupted
	case c.PartiallyStale(DefaultPartialStreakThreshold) || c.SyncError != "":
		if c.PartialCause.Budget() {
			return HealthInProgress
		}
		return HealthPartial
	}
	return HealthOK
}

// partialNoNote is the note stored for a Partial sync whose collector gave no
// reason, so a partial connector never shows an empty explanation.
const partialNoNote = "sync finished partial: a collector skipped part of its collection without reporting why (a permission gap, throttle or deadline)"

var (
	ErrNotFound      = errors.New("connector: not found")
	ErrNameTaken     = errors.New("connector: name already used for this type")
	ErrInvalidType   = errors.New("connector: invalid type")
	ErrMissingName   = errors.New("connector: name is required")
	ErrMissingConfig = errors.New("connector: missing required config key")
	ErrReadOnly      = errors.New("connector: connector is read_only — upgrade to read_write to enable executor actions")
)

var ErrKubernetesScopeConflict = errors.New("connector: Kubernetes inventory scope conflict")

// A Kubernetes connector's config "mode" says how the worker reaches the
// cluster: empty, the default, is the cluster the worker runs in; "eks" is an
// EKS cluster read from outside it, named by region and cluster_name.
const (
	KubernetesKeyMode = "mode"
	KubernetesModeEKS = "eks"
)

var (
	ErrNoConnectionTest   = errors.New("connector: connection tests are available for aws_org connectors and kubernetes connectors in eks mode")
	ErrNoKubernetesTester = errors.New("connector: EKS connection tests are not wired in this process")
)

// ConnectionCheck is one step of a live connection test, in the order run.
// A failed step's Detail names its likely cause; the steps after a failed
// one that needs it are not run.
type ConnectionCheck struct {
	Name   string
	OK     bool
	Detail string
}

// AssetHashEntry carries the full context for a richer hash upsert that tracks
// per-asset change history in connector_asset_hashes.
type AssetHashEntry struct {
	AssetID string
	Hash    string
	PubIP   string // current public IP (stored as curr_public_ip; rotated to prev on change)
	// PubIPUnread is true when the collector could not read the public IP
	// this sweep (asset.PublicIPUnread): the stored address is kept, so an
	// unread IP is never recorded as a lost exposure.
	PubIPUnread bool
	AssetName   string // current name (stored as curr_name; rotated to prev on change)
	// AssetType is asset.Asset.Type at write time. It is the
	// granularity the scope-aware deletion decision in internal/jobs/sync_deletion_scope.go
	// needs: an absence is only evidence of deletion for a type a completed
	// collector scope this sweep proved it fully enumerated
	// (collect.Result.CompletedEnumerations). Leaving it empty is safe (see
	// StoredAssetHash) but means the row can never become a deletion
	// candidate.
	AssetType string
	// Region is asset.Asset.Region at write time. A
	// region-scoped collector family's completed-scope claim only covers ONE
	// region ("eu-west-1/ec2:instances" proves nothing about eu-west-2) —
	// see internal/app/forget.Family.RegionScoped, the already-audited grammar
	// this same field is matched against in internal/jobs/sync.go's
	// coveredScopes/isCovered. Leaving it empty is safe (see StoredAssetHash)
	// but means the row can never match a region-scoped completed scope.
	Region string
	// AccountID is asset.Asset.AccountID at write time: an account-scoped
	// completeness claim (collect.ScopeEnumeration.Account) covers only rows
	// of its own account, so a connector repointed at another account never
	// reads the old account's inventory as deleted.
	AccountID string
}

// StoredAssetHash is a stored connector_asset_hashes row's read side —
// GetAssetHashes' result. Hash detects content change; AssetType is what lets
// internal/jobs/sync_deletion_scope.go's findDeletedAssets decide whether this row's absence
// from a sweep is evidence of deletion at all.
//
// AssetType is empty for any row a collector wrote without populating
// AssetHashEntry.AssetType. An empty (or otherwise unrecognised) AssetType
// MUST be treated as "not attributable to any completed scope" — i.e. NEVER a
// deletion candidate. A zero value must not read as a safe default: an
// "unknown" type satisfies no exclusion, so treating it as attributable could
// mass-resolve findings the moment any scope completes.
type StoredAssetHash struct {
	Hash      string
	AssetType string
	// Region is the row's stored region. Empty/unrecognised
	// Region MUST be treated exactly like empty/unrecognised AssetType above:
	// "not attributable to any completed scope", never a deletion candidate —
	// a region-scoped family's completed scope proves only ITS region, and a
	// row with no recorded region can never be shown to match it.
	Region string
	// AccountID is the row's stored account; empty (a row written before the
	// column existed) matches no account-scoped claim.
	AccountID string
}

// Audit actions the connector service writes to audit_events, target_type
// AuditTargetConnector and target_id the connector id. Details name the
// config keys a connector was created with, never their values.
const (
	AuditActionCreate      = "connector.create"
	AuditActionModeChange  = "connector.mode_change" // details: before, after
	AuditActionDelete      = "connector.delete"
	AuditActionPurge       = "connector.purge"
	AuditActionPurgeFailed = "connector.purge_failed" // a purge that stopped part way: what it had already removed
	AuditTargetConnector   = "connector"
)

// PurgeResult reports what PurgeAndDelete actually did, so the caller (and the
// admin who triggered it) can see the blast radius rather than a bare "ok".
type PurgeResult struct {
	AssetsDeleted    int
	FindingsResolved int
	EdgesDeleted     int
}

// ErrNoAccountIdentity is returned when a connector's type has no known way to
// resolve the account/project/org it targets — PurgeAndDelete refuses rather
// than guessing which assets belong to it.
var ErrNoAccountIdentity = errors.New("connector: cannot resolve an account identity to purge for this connector type")

// ProvenCapability names a cross-sweep-persisted proof that a connector's
// credentials CAN do something a collector cannot always safely assume from
// ownership/config metadata alone — e.g. "sso_admin" for the AWS Identity
// Center delegated-admin gap (internal/collect/aws/identitycenter.go): AWS
// keeps InstanceMetadata.OwnerAccountId pinned to the management account
// even when SSO administration is delegated elsewhere, so ownership alone
// cannot tell a delegated admin apart from a genuine member account. A
// successful privileged call is the ONE signal that can, and this type is
// how that proof survives past the sweep that produced it.
//
// PROOF IS MONOTONIC: once proven, a capability is
// never unproven by this package. There is deliberately no unprove path — a
// transient failure must not cost a connector its proof, or the very next
// denial after a real regression starts would misread as the pre-proof
// no-op case again.
type ProvenCapability string

// CapabilitySSOAdmin is proven the moment an AWS connector's ListPermissionSets
// call succeeds even once — see internal/collect/aws/identitycenter.go.
const CapabilitySSOAdmin ProvenCapability = "sso_admin"
