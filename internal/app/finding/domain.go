// Package finding owns security findings — the output of CSPM checks (and
// later the scanner and supply-chain feeds). Findings are stored in ClickHouse
// and are the input to scoring and reasoning.
package finding

import (
	"errors"
	"strings"
	"time"
)

// GKEOpenEndpointKey records that the producer verified an unrestricted control plane.
const GKEOpenEndpointKey = "gke_open_endpoint_verified"

// Severity is the raw severity assigned by whatever produced the finding.
type Severity string

// EnrichmentCheckLimit bounds the cache/fingerprint working slice within a
// projected drift page. Scoring and conditional cache writes remain smaller.
const EnrichmentCheckLimit = 500

// EnrichmentCheck contains only the latest change-gate inputs. It deliberately
// cannot be passed to finding writers or scorers, which require a full Finding.
type EnrichmentCheck struct {
	ID, Source, Type, ResourceID, CheckID string
	Severity                              Severity
	ResolvedAt                            time.Time
	Score                                 uint8
	KnownExploited                        bool
	Metadata                              map[string]string
	// MustFixReason is the stored must-fix reason, read only when it starts
	// with one of the caller's reason prefixes (empty otherwise), so the page
	// stays narrow.
	MustFixReason string
}

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// ParseSeverity reads a caller-supplied severity: case-insensitive, and false
// for anything that is not one of the Severity constants, so a filter on an
// unknown value is refused instead of matching nothing.
func ParseSeverity(s string) (Severity, bool) {
	switch sev := Severity(strings.ToLower(strings.TrimSpace(s))); sev {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return sev, true
	}
	return "", false
}

// Finding is one detected issue against one resource. ID is deterministic
// (derived from source + check + resource) so re-scans upsert the same row via
// ClickHouse ReplacingMergeTree instead of duplicating.
//
// Severity is the raw scanner input. Score is the contextual risk assessment
// produced by enrichment (internal/app/enrich) — it is the value the product
// surfaces and sorts on; severity is only an input to it. A KEV-only update
// advances EnrichedAt and clears ScoreBand until the finding is rescored.
type Finding struct {
	ID           string
	Source       string // cspm, nuclei, supply_chain, ...
	Type         string // category, e.g. "exposure", "misconfiguration"
	Severity     Severity
	Title        string
	Description  string
	ResourceType string
	ResourceID   string
	ResourceName string
	Region       string
	CheckID      string
	Remediation  string
	// DetectedAt is the MOST RECENT emission's timestamp, not the first. Every
	// producer stamps `now` on every re-emission and nothing carries the old
	// value forward, so this is "last detected". It is the list sort key and the
	// TTL anchor — read FirstDetectedAt for anything that means age.
	DetectedAt time.Time
	// FirstDetectedAt is the first observation of this finding, immutable under
	// re-observation: Service.RecordObserved pins it to the stored value for any
	// id that already exists, and the repo reads it as min-over-nonzero across
	// surviving row versions so a stray producer write cannot move it forward.
	// This is the ONLY age input any scoring source may read (the
	// FindingAge). Zero means "never established" — treat as unknown and do not
	// demote (absence of evidence never demotes).
	FirstDetectedAt time.Time
	// Metadata holds scanner-native context with no dedicated column — e.g. a
	// nuclei finding's matched_url, evidence, and references. Persisted in the
	// findings `tags` Map column. Nil/empty for sources that don't set it.
	Metadata map[string]string

	// Enrichment outputs -- the ten fields live in their own table
	// (finding_enrichment), written ONLY by enrich/KEV via Service.RecordEnrichment
	// and read back via a LEFT JOIN on every finding reader (Get/ByIDs/
	// ByResourceIDs/List/Summary/Clusters/the risk rollups). No producer or
	// lifecycle write touches `findings`' own copies of these columns, so a
	// producer re-observation can never reset them to zero on the next Upsert.
	// Tag any new enrichment output here AND in Enrichment/EnrichmentOf
	// (domain.go) -- there is no test deriving one list from the other, so
	// both must be updated by hand.
	Score      uint8  // contextual risk score 0–100 (0 = not yet enriched)
	ScoreBand  string // enrich.Band classification of Score
	EnrichedAt time.Time
	// KnownExploited is set by the KEV refresh job when CheckID is a CISA-KEV CVE;
	// the enrichment KEV source reads it (no second catalog lifecycle).
	KnownExploited bool

	// Structural "safe to fix" signal, computed at enrich time from graph
	// structure alone (no LLM) — the "will fixing this break anything?" axis, the
	// inverse of attack blast radius (see internal/app/enrich/safety.go). Unlike
	// the reasoncache safety_band (populated only once a finding is reasoned),
	// these are set on every enriched finding, so a freshly-onboarded environment
	// has an actionable "start here" worklist immediately.
	Dependents  uint16 // distinct assets that depend on this resource (would break if it changed)
	Unused      bool   // resource looks decommissioned (stale / inactive / orphaned)
	SafetyClass string // advisory: "safe" | "caution" | "risky" | "" (unknown/unenriched)
	FixTarget   string // compact fix location, e.g. "repo:org/name" | "console:aws:eu-west-1" | ""
	// DependentsRead is what Dependents measured (DependentsReadExact,
	// DependentsReadFloor), "" when it measured nothing (domain_dependents.go).
	DependentsRead string

	// Evidence-backed urgency tier, computed at enrich from real
	// reachability + exploitability + blast + compensating controls — NOT the score.
	// "must_fix" | "elevated" | "unproven" | "contained" | "controlled" | "routine" | ""
	// (unenriched). "routine" is the classifier's fall-through — weighed, no urgency
	// evidence — and is the MAJORITY verdict; it ranks below "contained".
	MustFixClass  string
	MustFixReason string // compact evidence, e.g. "internet-reachable (2 hops) · KEV · blast 42"

	// Routing context, stamped by enrich from the finding's asset
	// (asset.ResolveOwnership, asset.ClassifyEnvironment) into finding_enrichment
	// beside the outputs above, so the list can filter and facet on it without a
	// query-time join to `assets` (ADR 089). OwnerSource "" means resolution has
	// not run on this finding yet or could not complete — NEVER "unowned", which
	// is OwnerSource "none". Environment "" likewise means not yet stamped;
	// "unknown" is the classifier's real answer.
	OwnerTeam       string
	OwnerSource     string // tag | codeowners | iac | none | ""
	OwnerConfidence string // high | medium | low | ""
	Environment     string // prod | staging | dev | unknown | ""

	// Lifecycle. LastRecordedAt is when the observation was last written
	// (column last_observed_at): on first detection, on any change, and
	// otherwise at most once every observationRestampAfter while
	// re-observations change nothing. It is not a per-sync heartbeat: a finding
	// re-confirmed by the latest sync can read up to about a day older, and
	// checks on an unchanged resource re-run daily, not every sync. ResolvedAt is set by the
	// sync-time reconcile when the checks ran on this finding's resource and did
	// NOT re-emit it (fixed), or the resource was deleted; cleared on reappearance
	// (regression). Zero ResolvedAt = open. Readers exclude resolved by default.
	LastRecordedAt time.Time
	ResolvedAt     time.Time
	// ResolutionReason records WHY it resolved (see resolution.go). Empty on an
	// open finding, and on rows resolved before the column existed.
	ResolutionReason ResolutionReason
}

// ProvenanceConnectorKey is the Metadata key naming the listing whose sweep
// last emitted a provider-native finding: the connector id for a connector
// sweep (the same key the sync worker stamps on assets), or the fetcher's scope
// for a feed with no connector — "gcp_scc:organizations/<id>" for the SCC
// worker. Findings have no account or connector column, and a provider-native
// feed's absence can only be judged against the listing that produced it, so
// this tag is what scopes that judgement to one listing.
const ProvenanceConnectorKey = "prov_connector_id"

// AWSAccountKey is the Metadata key naming the AWS account a provider-native
// AWS finding belongs to (GuardDuty's AccountId): a delegated-administrator
// detector lists its members' findings, so the connector that read one does
// not say whose it is. Absent means unknown.
const AWSAccountKey = "aws_account_id"

// GuardDuty's own timestamps of a GuardDuty finding (RFC 3339, as GuardDuty
// reports them). DetectedAt is re-stamped on every sync, so these are the
// only record of when GuardDuty saw the activity. Absent means unknown.
const (
	GuardDutyCreatedAtKey = "guardduty_created_at"
	GuardDutyUpdatedAtKey = "guardduty_updated_at"
)

// SecretValidityKey is the Metadata key carrying GitHub's own check of whether a
// leaked secret still works (the secret-scanning alert's `validity`): one of the
// SecretValidity* values below, or absent when GitHub reported none (validity
// checks are off, or the provider is not one GitHub can check). Absent means
// unknown, never "not live".
const SecretValidityKey = "secret_validity"

// NoFixedVersionRemediation is the remediation a package finding carries when
// its producer could not derive a fixed version from the advisory. It says the
// fix is unknown, not that the advisory has none, so it is never shown as a
// fix.
const NoFixedVersionRemediation = "No fixed version identified for this package release; review the advisory."

// CodeScanPathKey is the Metadata key on a ghas_code_scanning finding naming
// the repository file its latest alert instance is in.
const CodeScanPathKey = "path"

// EscalationKey is the Metadata key on a ciem_privesc finding giving the
// engine's escalation verdict: EscalationProven, or EscalationUnknown for an
// assume-chain path (sts:AssumeRole, a trust-policy rewrite) that reaches no
// principal known to be more privileged. There is no "disproven": proving a
// path reaches nothing new needs data the collectors do not read. Absent — a
// finding the CIEM engine wrote before it stamped this — reads as the earlier
// behaviour, an escalation. EscalationDetailKey says why.
const (
	EscalationKey       = "escalation"
	EscalationDetailKey = "escalation_detail"
	EscalationProven    = "proven"
	EscalationUnknown   = "unknown"
)

// PrivescType is the Type of a CIEM privilege-escalation finding.
const PrivescType = "ciem_privesc"

// EscalationTargetUnreadKey is "true" on a ciem_privesc finding whose
// escalation is unknown because the read of its targets in other accounts
// failed: the gap is a failed read, not targets read and found short, so it
// is never classed unproven on it.
const EscalationTargetUnreadKey = "escalation_target_unread"

// GrantedByKey is the Metadata key on a ciem_privesc finding naming the
// policy statements that grant the path ("<policy> statement <n> (<hash>)",
// "; "-joined). One managed policy attached to thousands of roles is one
// grant to fix: clusters group a check's findings by it.
const GrantedByKey = "granted_by"

// The validity values GitHub reports on a secret-scanning alert.
const (
	SecretValidityActive   = "active"   // the provider accepted the credential
	SecretValidityInactive = "inactive" // the provider rejected it: revoked or expired
	SecretValidityUnknown  = "unknown"  // GitHub could not tell
)

// Advisory-rating Metadata keys on a package finding (osv.Hit.Metadata).
const (
	// DistroSeverityKey is the distribution's own rating of the CVE for the
	// package's release ("unimportant", "negligible", "low", …), set when it
	// decided the finding's severity. Absent means the distribution gave none.
	DistroSeverityKey = "distro_severity"
	// RecordSeverityKey is the severity the advisory's CVSS vector or GHSA label
	// gives (NVD's view), set alongside DistroSeverityKey.
	RecordSeverityKey = "cvss_severity"
	// DistroRatedPackageKey is the package the distribution's rating is for,
	// set alongside DistroSeverityKey: the source package for a family that
	// rates source packages (Debian rates openssh, not openssh-client).
	DistroRatedPackageKey = "distro_rated_package"
	// DisputedKey is "true" when the CVE description carries the DISPUTED marker.
	DisputedKey = "disputed"
	// RelatedCVEsKey lists, comma-separated, upstream CVEs that are context,
	// not identity: a different implementation's vulnerability. Deliberately
	// not "cve", which KEV and EPSS match on.
	RelatedCVEsKey = "related_upstream_cves"
	// DataNoticeKey marks a distribution notice that ships reference data
	// (timezones, CA certificates, release tables) and names no CVE: an
	// outdated package, not a vulnerability. Its value says which notice type.
	DataNoticeKey = "data_notice"
)

// SourceIaC is the source of findings raised by scanning the code a repository
// declares (Terraform, Kubernetes manifests, Helm), not by observing a deployed
// resource. Its check IDs are live registry check IDs, but the finding sits on
// the github_repo, and the declaration may be a sample, a fork or a module that
// was never applied: it is evidence of what code says, never of live state.
const SourceIaC = "iac"

// OpenChecks is the check IDs with an open finding, split by what the
// finding observed. Live: a finding from any source but SourceIaC. Declared: a
// SourceIaC finding. A check can be in both.
// ExcludedScope is a region a connector does not read because an admin
// excluded it. Inventory read there before is last known, so compliance does
// not count its findings as failing evidence.
type ExcludedScope struct {
	ConnectorID string
	Region      string
}

type OpenChecks struct {
	Live     []string
	Declared []string
}

// CheckResources is one check's open live evidence: the distinct resources its
// findings name, and whether any of its findings names no resource (Unnamed).
// An unnamed finding is evidence about a resource nobody can point at, so no
// per-resource decision can account for it.
type CheckResources struct {
	Resources []string
	Unnamed   bool
}

// ResourceCount is CheckResources without the IDs: how many distinct
// resources the open live findings name, and whether one names none.
type ResourceCount struct {
	Resources int
	Unnamed   bool
}

// ControlCheck pairs a compliance control with one of its checks, so
// OpenResourceCounts can count distinct resources per control.
type ControlCheck struct {
	Control string
	Check   string
}

// ControlCheckResource is one resource of a control's check that
// OpenGradeCounts leaves out (a compliance exception sets it aside).
type ControlCheckResource struct {
	Control  string
	Check    string
	Resource string
}

// GradeCounts is how one control's check's open live findings were graded:
// how many carry each severity (as graded on the finding, not the check's
// catalog value) and each enrichment score band ("" for a finding not yet
// scored, which is unknown, never the lowest band).
type GradeCounts struct {
	BySeverity  map[Severity]int
	ByScoreBand map[string]int
}

// Findings is how many findings the counts cover.
func (g GradeCounts) Findings() int {
	n := 0
	for _, c := range g.BySeverity {
		n += c
	}
	return n
}

// ErrLiveOnlyNeedsCheck: Filter.LiveOnly without a CheckID.
var ErrLiveOnlyNeedsCheck = errors.New("finding: live_only needs a check_id")

// OpenKey is the narrow identity of an open finding: enough for a caller to
// decide whether it is a resolution candidate without hydrating the full row.
type OpenKey struct {
	ID     string
	Region string
	Type   string
}

// CheckMember is one open finding OpenByChecks lists: its id, its latest
// check, the metadata keys the caller named (no other key is read) and its
// current score band.
type CheckMember struct {
	ID        string
	CheckID   string
	ScoreBand string
	Metadata  map[string]string
}

// CheckListing is OpenByChecks' answer for one check. Truncated means the
// listing stopped at MaxCheckMembers: Members is then a subset, never the set.
type CheckListing struct {
	Members   []CheckMember
	Truncated bool
}

// MaxCheckMembers bounds the members OpenByChecks lists per check.
const MaxCheckMembers = 2000

// ResolutionCandidate contains the fields used to decide whether a current
// check finding can be resolved. It is not a replacement observation.
type ResolutionCandidate struct {
	ID         string
	Source     string
	Type       string
	ResourceID string
	CheckID    string
	ResolvedAt time.Time
}

// Resolved reports whether the finding has been auto-resolved (no longer
// observed by its emitting check, or its resource was deleted).
func (f Finding) Resolved() bool { return !f.ResolvedAt.IsZero() && f.ResolvedAt.Year() > 2000 }

// Enrichment is the write model for the ten enrichment-output fields on
// Finding, targeting the finding_enrichment table instead of the
// full findings row. Written ONLY by enrich/KEV (Service.RecordEnrichment) —
// no producer or lifecycle path writes this table, which is the whole point:
// a producer re-observation's full-row Upsert on `findings` has no shared row
// to lose an enrichment update on, and no shared
// COLUMN either -- insertFindings writes none of these ten.
type Enrichment struct {
	ID             string
	Score          uint8
	ScoreBand      string
	KnownExploited bool
	Dependents     uint16
	Unused         bool
	SafetyClass    string
	FixTarget      string
	MustFixClass   string
	MustFixReason  string
	EnrichedAt     time.Time
	// Routing context (see Finding). Carried through EnrichmentOf like the
	// outputs above, so a KEV write built from a ByIDs re-read keeps it.
	OwnerTeam       string
	OwnerSource     string
	OwnerConfidence string
	Environment     string
	DependentsRead  string // what Dependents measured (Finding.DependentsRead)
}

// EnrichmentOf extracts f's Enrichment view — the ten enrichment-output
// fields, keyed by id. Exported so score-writers (enrich, the KEV refresh) can
// build their RecordEnrichment argument from a Finding instead of re-deriving
// the field list at each call site.
// There is no reflection or struct tag tying this list to Finding's own
// enrichment fields -- both this function and Finding's doc comment above
// must be updated by hand when a new enrichment output is added.
func EnrichmentOf(f Finding) Enrichment {
	return Enrichment{
		ID:             f.ID,
		Score:          f.Score,
		ScoreBand:      f.ScoreBand,
		KnownExploited: f.KnownExploited,
		Dependents:     f.Dependents,
		Unused:         f.Unused,
		SafetyClass:    f.SafetyClass,
		FixTarget:      f.FixTarget,
		MustFixClass:   f.MustFixClass,
		MustFixReason:  f.MustFixReason,
		EnrichedAt:     f.EnrichedAt,

		OwnerTeam:       f.OwnerTeam,
		OwnerSource:     f.OwnerSource,
		OwnerConfidence: f.OwnerConfidence,
		DependentsRead:  f.DependentsRead,
		Environment:     f.Environment,
	}
}

// OwnerUnowned is the Filter.Owner value selecting findings whose owner
// resolved to nobody (OwnerSource "none").
const OwnerUnowned = "unowned"

// Unowned reports whether routing should treat f as nobody's: resolved to no
// owner, or not resolved at all. The second case is deliberate — an alert for a
// finding whose owner we could not establish must still reach someone, so it
// goes wherever unowned findings go rather than nowhere.
func (f Finding) Unowned() bool { return f.OwnerSource == "" || f.OwnerSource == "none" }

// Reasons served for a finding with no must-fix class and no stored reason.
const (
	MustFixReasonNotEnriched = "no urgency class yet: the finding has not been enriched"
	MustFixReasonUnstated    = "no urgency class: it was enriched before the classifier named what it could not weigh, " +
		"and is re-classified on its next enrichment"
)

// The routine reasons enrichment stores for a finding with public access and
// no exploitability evidence, by asset.PublicAccessOf's verdict. The must-fix
// lens promotes on exploitability, and public access alone is not that, so the
// class stays routine; but the bare "no exploitability evidence" reason would
// hide what is known about the resource's exposure, so these say both.
const (
	MustFixReasonPublicAccessObserved = "public access observed, but no exploitability evidence (no KEV, no privilege-escalation path), so not promoted; the score carries the exposure"
	MustFixReasonPublicAccessPossible = "public access possible (the exposure rules grade it possible, not confirmed), but no exploitability evidence (no KEV, no privilege-escalation path), so not promoted"
)

// PublicAccessShown is the public-access verdict enrichment stored in the
// must-fix reason (asset.PublicAccessObserved or PublicAccessPossibly), or ""
// when it stored neither: what a list row's badge says without re-reading the
// resource's exposure.
func (f Finding) PublicAccessShown() string {
	switch f.MustFixReason {
	case MustFixReasonPublicAccessObserved:
		return "observed"
	case MustFixReasonPublicAccessPossible:
		return "possible"
	}
	return ""
}

// MustFixReasonShown is the must-fix reason a reader is served. A finding
// with no class always says why, even one stored before the classifier named
// its unknowns: a blank class with a blank reason read as nothing to say.
func (f Finding) MustFixReasonShown() string {
	switch {
	case f.MustFixClass != "" || f.MustFixReason != "":
		return f.MustFixReason
	case f.EnrichedAt.IsZero() || f.EnrichedAt.Year() < 2000:
		return MustFixReasonNotEnriched
	}
	return MustFixReasonUnstated
}

// EnrichmentState is how far enrichment has got on a finding. It exists because
// every enrichment output uses "" / 0 for BOTH "the pipeline has not run" and
// "the pipeline ran and the answer is genuinely nothing" — an ambiguity that
// misleads audits and, worse, is what the UI ends up rendering. safety_class,
// score and score_band all carry that double meaning, so callers must be able
// to tell "the pipeline has not run" from "it ran and found nothing", which is what
// this closed enum is for — never an empty string on the wire.
//
// must_fix_class names "weighed, no urgency evidence" as a verdict of its own
// (MustFixRoutine), so a blank there never means "weighed and found nothing":
// it means enrichment has not run, or the classifier failed open on missing
// evidence (for example no resource, unknown repo visibility, a truncated
// supply-chain walk, a package or code-scanning alert with no deployment lineage,
// or no RBAC subject evidence). enrichment_state is the authority on whether the pipeline
// ran, which is why the frontend keeps its fallback.
type EnrichmentState string

const (
	// StateNeverEnriched: no current score is established, either because there
	// is no enrichment or because a KEV update is awaiting rescoring.
	StateNeverEnriched EnrichmentState = "never_enriched"
	// StateStale: enriched, but longer ago than StaleEnrichmentAfter — the outputs
	// reflect a prior state of the graph, and possibly a prior version of the
	// scoring logic.
	StateStale EnrichmentState = "stale"
	// StateEnriched: enriched recently. A zero-valued output here is a real answer.
	StateEnriched EnrichmentState = "enriched"
)

// StaleEnrichmentAfter is when an enriched finding's outputs stop being
// trustworthy. Twice the enrich freshness backstop (jobs.defaultEnrichMaxAge,
// 24h): one missed backstop is ordinary sweep lag, two means this finding is
// not being reached.
const StaleEnrichmentAfter = 48 * time.Hour

// EnrichmentStateAt reports how far enrichment has got, as of now. Pure: the
// caller supplies the clock so handlers and tests agree.
func (f Finding) EnrichmentStateAt(now time.Time) EnrichmentState {
	// A KEV update versions the enrichment row but clears the score band until
	// rescoring. An unset timestamp reads back as the epoch, not Go's zero time.
	if f.ScoreBand == "" || f.EnrichedAt.IsZero() || f.EnrichedAt.Year() <= 2000 {
		return StateNeverEnriched
	}
	if now.Sub(f.EnrichedAt) > StaleEnrichmentAfter {
		return StateStale
	}
	return StateEnriched
}

// ScoreKnown reports whether the score comes from current enrichment.
func ScoreKnown(f Finding) bool {
	return f.EnrichmentStateAt(time.Now()) == StateEnriched
}

// Filter narrows a ListFindings query. Zero values mean "no filter".
type Filter struct {
	Source      string
	Severity    Severity
	ResourceID  string   // only findings on this resource (for graph-aware enrichment)
	ResourceIDs []string // only findings on any of these resources
	CheckID     string   // only findings from this check (drill-down from a cluster)
	// CheckIDIn narrows to an exact set of checks (a Posture control's checks).
	CheckIDIn []string
	// IDIn narrows to an exact set of findings: a link from a set that counts
	// findings (a queue cluster, an escalation hotspot) opens exactly them.
	IDIn []string
	// Category and Provider narrow by what the check id says it is (the
	// Findings "type" and provider filters; repo_check_filters.go holds the
	// rules). Search is a case-insensitive substring of the latest title,
	// the check id or the resource id.
	Category    string
	Provider    string
	Search      string
	MinScore    uint8 // exclude findings below this enriched score
	SortByScore bool  // sort by enriched score desc instead of detected_at desc
	SafeOnly    bool  // only findings classed structurally safe to fix (safety_class = 'safe')
	MustFixOnly bool  // only findings classed evidence-backed must-fix (must_fix_class = 'must_fix')
	// MustFixClass narrows to one urgency class (must_fix, elevated, contained
	// or routine, see MustFixClasses); must_fix is the Must fix tab, as MustFixOnly.
	MustFixClass string
	Unenriched   bool // only never-enriched findings (enriched_at unset) — the score-0 backlog
	// Owner narrows to one owner team (as stored: asset.NormalizeOwner form), or
	// OwnerUnowned for findings whose owner resolved to nobody. Environment
	// narrows to one classified environment (prod|staging|dev|unknown). Both read
	// finding_enrichment, so a finding enrich has not reached yet matches neither.
	Owner string
	// OwnerIn, set by Service.List from Owner, are the asset.NormalizeOwner
	// forms the stored owner must fold to: Owner's alias group, so a filter on
	// any label of a team (or an email address without its domain) selects
	// the findings stored under every other.
	OwnerIn     []string
	Environment string
	// StaleFirst sorts already-enriched findings by enriched_at ascending (oldest first)
	// instead of detected_at descending, and excludes the never-enriched (Unenriched
	// already owns those). The enrich drift-pass sweep uses this: without it, a filter
	// with no ordering hook restarts from the newest-detected finding every tick, so a
	// corpus bigger than one tick's budget never has its tail re-enriched — a finding
	// scored before a new enrich feature (e.g. must_fix_class) shipped stays on
	// that stale classification indefinitely. Cache hits do not change enriched_at,
	// so bounded sweeps must persist their enumeration cursor across ticks.
	StaleFirst bool
	// EnrichedBefore freezes an enrichment-time pass boundary. Rows rescored after
	// the boundary are excluded from that pass, even when their sort keys move.
	EnrichedBefore time.Time
	// OldestFirst sorts by detected_at ASCENDING instead of the default descending.
	// A sweep with a per-tick scan ceiling and a cursor that resets each tick can
	// only ever see the newest N findings; if the backlog it exists to drain is
	// OLDER than that window, it re-examines the same live rows forever and
	// resolves nothing. Ordering oldest-first puts the backlog directly under the
	// ceiling. Pairs naturally with DetectedBefore to bound the candidate set.
	OldestFirst bool
	// NewestFirstSeen is the Findings page's "Newest" (sort=detected): first
	// observation descending. detected_at is re-stamped by every sweep, so
	// ordering by it lists whatever the last sync re-observed, not what is new.
	NewestFirstSeen bool
	IncludeResolved bool // include auto-resolved findings (resolved_at set); default false hides them
	// LiveOnly keeps only live evidence, as compliance counts it (OpenCheckIDs):
	// no IaC declaration, and no finding whose resource is verified gone (a
	// finding that names no resource stays). It needs CheckID, which scopes the
	// asset read; List refuses it without one (ErrLiveOnlyNeedsCheck).
	LiveOnly bool
	// ExcludedScopes, with LiveOnly, also drops findings on resources in
	// admin-excluded regions, as the compliance counts do. Service.List
	// fills it for a LiveOnly read.
	ExcludedScopes []ExcludedScope
	DetectedAfter  time.Time // for scan run findings: only findings after this time
	DetectedBefore time.Time // for scan run findings: only findings before this time
	Limit          int
	Cursor         string // keyset pagination cursor (opaque; see cursor.go)
	// WalkStart is when a score-sorted walk's first page was read: the next
	// page's cursor carries it (EncodeScoreCursor). ParseListFilter sets it.
	WalkStart time.Time
	// CVEIn restricts to findings whose check_id IS a CVE in this list, OR whose
	// tags["cve"] metadata is — mirroring kev.findingCVE's own two-lineage match
	// (scanner/OSV findings key check_id on the CVE directly; nuclei findings key
	// on a template slug and carry the CVE in metadata instead). Matched
	// case-insensitively (upper() both sides in SQL), matching kev.Catalog's own
	// upper-casing. Pushed into the pre-aggregation WHERE (repo.go), not a Go-side
	// filter: check_id (like source/resource_id) is baked into the finding's
	// deterministic ID, so it is identical across every ReplacingMergeTree version
	// and safe to filter before GROUP BY — without it, the KEV refresh job
	// re-aggregates the entire per-source subset on every pagination page (the
	// GROUP BY runs before ORDER BY/LIMIT, so a smaller page doesn't reduce the
	// aggregation cost, only how many times it repeats it), which can hit
	// ClickHouse's per-query timeout on a large catalog. Mutually exclusive with
	// CheckID in practice (CheckID is a single exact drill-down value; CVEIn is
	// this multi-value need) — nothing enforces that, so a caller combining both
	// gets their AND, which is likely not what either meant, but is not a
	// data-safety issue either way.
	CVEIn []string
	// ResourceAccountIn restricts to findings whose resource (as it was last
	// observed) is an inventoried asset of one of these accounts: an agent
	// limited to some accounts (estatescope). A finding whose resource is not
	// in the inventory matches none. Empty means no filter.
	ResourceAccountIn []string
}

// EnrichmentPage carries IDs and the original selection seek key. It is not a
// hydrated finding page; its length and cursor come from one source statement.
type EnrichmentPage struct {
	IDs    []string
	Cursor string
}

var ErrNotFound = errors.New("finding: not found")

// ErrNeedsPerson: an API-key request to resolve a finding that only a person
// on a signed-in session may close (Service.ResolveManually).
var ErrNeedsPerson = errors.New("finding: this finding can only be resolved from a signed-in session")

// NeedsPersonError is ErrNeedsPerson with the agent guard's reason.
type NeedsPersonError struct{ Reason string }

func (e *NeedsPersonError) Error() string { return ErrNeedsPerson.Error() + " (" + e.Reason + ")" }

func (e *NeedsPersonError) Unwrap() error { return ErrNeedsPerson }

// ErrInvalidResolution is returned when a resolution carries no valid reason.
// Resolving without saying why is what made check quality unmeasurable, so it is
// an error rather than a defaulted empty string (see resolution.go).
var ErrInvalidResolution = errors.New("finding: invalid resolution reason")

// ErrResultTooLarge is returned when a batch read's result exceeds its OOM guard.
// Callers MUST treat it as a skipped read (fail-closed), never as an empty or
// partial result: on the lifecycle paths a partial finding set that looks complete
// silently under-resolves.
var ErrResultTooLarge = errors.New("finding: result too large")

// LegacyRoutineReason is the routine must-fix reason enrich wrote before it
// said what the evidence shows rather than asserting a negative. A finding
// scored before then keeps it until it is scored again.
const LegacyRoutineReason = "no urgency evidence: not exploitable (no KEV, no privilege escalation path)"

// RoutineReason is the routine reason enrich writes now
// (enrich.NoExploitabilityEvidence, pinned equal by a test there).
const RoutineReason = "no exploitability evidence (no KEV, no privilege-escalation path)"

// CurrentMustFixReason reads a stored must-fix reason in the current wording:
// the legacy routine reason becomes RoutineReason, anything else is unchanged.
func CurrentMustFixReason(reason string) string {
	if reason == LegacyRoutineReason {
		return RoutineReason
	}
	return reason
}

// IsCodeFinding reports whether a finding is a pre-deployment code issue: an
// IaC misconfiguration or a code-scanning hit, both on the github_repo.
func IsCodeFinding(f Finding) bool {
	return f.Source == "iac" || f.Source == "ghas_code_scanning"
}

// IsCIDefinitionFinding reports whether a code finding is about the
// repository's CI itself: a GitHub Actions rule (CodeQL's actions/* queries:
// code injection, untrusted checkout, artifact or cache poisoning) or any
// finding in a workflow or action definition. Its blast radius IS the
// repository's CI graph (the workflows, their App token scopes and OIDC
// roles), so it is scored on it like any graph resource.
func IsCIDefinitionFinding(f Finding) bool {
	if !IsCodeFinding(f) {
		return false
	}
	if strings.HasPrefix(strings.ToLower(f.CheckID), "actions/") {
		return true
	}
	for _, p := range []string{f.Metadata[CodeScanPathKey], f.Metadata["iac_file"]} {
		if strings.HasPrefix(p, ".github/workflows/") || strings.HasPrefix(p, ".github/actions/") {
			return true
		}
	}
	return false
}

// LeakedSecretBlastReason is why a leaked secret's blast radius is unmeasured.
const LeakedSecretBlastReason = "what a leaked credential can access is not modelled, " +
	"and the repository's CI graph is not its blast radius"

// RepoBlastNotItsOwn returns why the blast radius of the repository a
// finding sits on is not the finding's own, or "" when it is. A leaked
// secret reaches whatever the credential grants, and a declaration in code
// (an IaC manifest, a vulnerable dependency) whatever it deploys as; neither
// is the repository's workflows and token scopes, so every reader (scoring,
// the finding's context, the decision) reads the radius as unmeasured
// rather than walking the repository. A finding in the CI itself does reach
// that graph.
func RepoBlastNotItsOwn(f Finding) string {
	switch {
	case f.Source == "ghas_secrets":
		return LeakedSecretBlastReason
	case IsCodeFinding(f) && !IsCIDefinitionFinding(f):
		return f.Source + " findings are declared in code; the repository's CI graph is not their blast radius"
	}
	return ""
}
