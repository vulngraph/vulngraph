package findingctx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// Response is the wire shape of GET /api/findings/{id}, shared with the MCP
// get_finding_context tool.
type Response struct {
	ID             string    `json:"id"`
	Source         string    `json:"source"`
	Type           string    `json:"type"`
	Severity       string    `json:"severity"`
	Title          string    `json:"title"`
	Description    string    `json:"description,omitempty"`
	ResourceType   string    `json:"resource_type,omitempty"`
	ResourceID     string    `json:"resource_id,omitempty"`
	ResourceName   string    `json:"resource_name,omitempty"`
	Region         string    `json:"region,omitempty"`
	CheckID        string    `json:"check_id,omitempty"`
	Remediation    string    `json:"remediation,omitempty"`
	Score          uint8     `json:"score"`
	ScoreBand      string    `json:"score_band"`
	KnownExploited bool      `json:"known_exploited"`
	DetectedAt     time.Time `json:"detected_at"`
	// Lifecycle, as the findings list serves it: first_detected_at is the
	// first observation (detected_at is the latest), and resolved_at with
	// resolution_reason say whether and why the finding stopped being observed.
	// Each is absent when never set.
	FirstDetectedAt  *time.Time               `json:"first_detected_at,omitempty"`
	LastRecordedAt   *time.Time               `json:"last_recorded_at,omitempty"`
	ResolvedAt       *time.Time               `json:"resolved_at,omitempty"`
	ResolutionReason finding.ResolutionReason `json:"resolution_reason,omitempty"`
	// FixTarget is enrich's compact "where to fix" hint, e.g. "repo:org/name".
	FixTarget string `json:"fix_target,omitempty"`
	// Metadata is the scanner-native context with no column of its own (e.g. a
	// secret's validity, which feeds must_fix_class); matched_url, evidence and
	// references below are read from it.
	Metadata map[string]string `json:"metadata,omitempty"`

	// Enrichment verdicts. must_fix_class and safety_class are not omitempty:
	// "" is a real verdict on both, and must be read against enrichment_state
	// to tell a real answer from an absent one.
	EnrichmentState finding.EnrichmentState `json:"enrichment_state"`
	EnrichedAt      *time.Time              `json:"enriched_at,omitempty"`
	MustFixClass    string                  `json:"must_fix_class"`
	MustFixReason   string                  `json:"must_fix_reason,omitempty"`
	SafetyClass     string                  `json:"safety_class"`

	// Routing context (ADR 089), as stamped by enrich — the same values the
	// findings list filters on. owner_source/environment "" = not yet stamped.
	OwnerTeam       string `json:"owner_team,omitempty"`
	OwnerSource     string `json:"owner_source"`
	OwnerConfidence string `json:"owner_confidence,omitempty"`
	Environment     string `json:"environment"`

	// The enrichment logic version the stored score, band and must-fix class
	// were computed under ("" when scored before versions were recorded).
	// score_logic_stale=true means an older version than the deployed one: a
	// logic re-score pass has not reached the finding, and the verdict is the
	// old logic's. Both are absent when the finding was never scored (there is
	// no verdict to be current) and when score_logic_known is false (the read
	// failed), so neither reads as "current".
	ScoreLogicKnown   bool   `json:"score_logic_known"`
	ScoreLogicVersion string `json:"score_logic_version,omitempty"`
	ScoreLogicStale   *bool  `json:"score_logic_stale,omitempty"`

	// Suppression standing, so the panel's Suppress/Unsuppress toggle reflects
	// reality. suppression_known=false means the read failed: is_suppressed is
	// then unmeasured and the client must not offer a toggle built on it.
	SuppressionKnown     bool       `json:"suppression_known"`
	IsSuppressed         bool       `json:"is_suppressed"`
	ExceptionExpired     bool       `json:"exception_expired"`
	SuppressionExpiresAt *time.Time `json:"suppression_expires_at,omitempty"`
	SuppressionReason    string     `json:"suppression_reason,omitempty"`
	SuppressedBy         string     `json:"suppressed_by,omitempty"`
	SuppressedAt         *time.Time `json:"suppressed_at,omitempty"`
	SuppressionReviewed  *time.Time `json:"suppression_last_reviewed_at,omitempty"`
	SuppressionReviewer  string     `json:"suppression_reviewed_by,omitempty"`

	// Notes are context people (or agents, until confirmed) attached to the
	// finding; they never change the score or the suppression. notes_known=false
	// means the read failed: notes is then absent and is not "no notes". notes
	// is also absent when known and empty.
	NotesKnown bool       `json:"notes_known"`
	Notes      []noteResp `json:"notes,omitempty"`

	// Code-to-cloud: the same check's finding on the other side of a
	// Terraform ownership edge. code_links_known=false means not read.
	CodeLinksKnown bool           `json:"code_links_known"`
	CodeLinks      []codeLinkResp `json:"code_links,omitempty"`

	// Supersession: where a re-keyed finding went, and what it replaced.
	// supersession_known=false means not read.
	SupersessionKnown bool     `json:"supersession_known"`
	SupersededBy      []string `json:"superseded_by,omitempty"`
	Supersedes        []string `json:"supersedes,omitempty"`

	// Where is the plain-words summary the finding page leads with: what is
	// affected, where it is, whether it runs, what it exposes and reaches,
	// where it came from, its owner, environment and fix (where.go).
	Where whereResp `json:"where"`

	// Narrative is the deterministic plain-English risk story (see narrative.go).
	Narrative         string                 `json:"narrative,omitempty"`
	RepositoryLineage *repositoryLineageResp `json:"repository_lineage,omitempty"`

	// Detection context — scanner-native fields (e.g. nuclei) that explain what
	// was found and where. Sourced from the finding's metadata map.
	MatchedURL string `json:"matched_url,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	References string `json:"references,omitempty"`

	// reasoning_known is true only when reasoning holds a decision;
	// reasoning_status says why it is false (not_yet_reasoned or unread).
	// factors_known is false when that read failed: an absent factors list is
	// then not "no breakdown".
	ReasoningKnown  bool           `json:"reasoning_known"`
	ReasoningStatus string         `json:"reasoning_status"`
	FactorsKnown    bool           `json:"factors_known"`
	Reasoning       *reasoningResp `json:"reasoning,omitempty"`
	Exposure        exposureResp   `json:"exposure"`
	Blast           blastResp      `json:"blast"`
	Provenance      provenanceResp `json:"provenance"`
	Impact          impactResp     `json:"impact"`
	Factors         []factorResp   `json:"factors,omitempty"`
	// FactorsAsOf is when the factors were recorded. Their details are a
	// snapshot from then, while narrative, blast and repository_lineage are live.
	FactorsAsOf *time.Time `json:"factors_as_of,omitempty"`
	Peers       []peerResp `json:"peers,omitempty"`
}

// whereResp is the Where summary. Every line has a state and a text; an
// unknown line says why in its text, never blank.
type whereResp struct {
	Kind        string        `json:"kind"`
	What        whereLineResp `json:"what"`
	Location    whereLineResp `json:"location"`
	Running     whereLineResp `json:"running"`
	Exposure    whereLineResp `json:"exposure"`
	Blast       whereLineResp `json:"blast"`
	Origin      whereLineResp `json:"origin"`
	Owner       whereLineResp `json:"owner"`
	Environment whereLineResp `json:"environment"`
	Fix         whereLineResp `json:"fix"`
}

type whereLineResp struct {
	State string          `json:"state"`
	Text  string          `json:"text"`
	Links []whereLinkResp `json:"links,omitempty"`
}

type whereLinkResp struct {
	Label string `json:"label"`
	Kind  string `json:"kind"`
	ID    string `json:"id"`
}

func whereResponse(w Where) whereResp {
	return whereResp{
		Kind: w.Kind, What: whereLineResponse(w.What), Location: whereLineResponse(w.Location),
		Running: whereLineResponse(w.Running), Exposure: whereLineResponse(w.Exposure),
		Blast: whereLineResponse(w.Blast), Origin: whereLineResponse(w.Origin),
		Owner: whereLineResponse(w.Owner), Environment: whereLineResponse(w.Environment),
		Fix: whereLineResponse(w.Fix),
	}
}

func whereLineResponse(l WhereLine) whereLineResp {
	out := whereLineResp{State: string(l.State), Text: l.Text}
	for _, k := range l.Links {
		out.Links = append(out.Links, whereLinkResp(k))
	}
	return out
}

type noteResp struct {
	ID         string    `json:"id"`
	Body       string    `json:"body"`
	Author     string    `json:"author"`
	AuthorKind string    `json:"author_kind"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func noteResponses(views []note.View) []noteResp {
	out := make([]noteResp, len(views))
	for i, v := range views {
		out[i] = noteResp{
			ID: v.ID, Body: v.Body, Author: v.Author, AuthorKind: v.AuthorKind,
			Status: v.Status, CreatedAt: v.CreatedAt, ExpiresAt: v.ExpiresAt,
		}
	}
	return out
}

type reasoningResp struct {
	ActionClass     string  `json:"action_class"`
	Summary         string  `json:"summary"`
	Rationale       string  `json:"rationale"`
	Outcome         string  `json:"outcome"`
	ConfidenceBand  string  `json:"confidence_band,omitempty"`
	ConfidenceScore float64 `json:"confidence_score"`
	EffectiveN      float64 `json:"effective_n"`
	SampleCount     int     `json:"sample_count"`
	BlastRadius     int     `json:"blast_radius"`
	// BlastRadiusKnown pairs with BlastRadius (not omitempty — false is the
	// load-bearing value): false means the decision's own blast-radius walk
	// failed, so BlastRadius is left at its zero value and the UI must render
	// "unmeasured" rather than a measured "0 reachable assets".
	BlastRadiusKnown bool `json:"blast_radius_known"`
	// BlastRadiusUnmeasuredReason says why a recorded blast radius of 0 is
	// reported unmeasured: the live walk failed, reaches assets, or cannot
	// measure the resource at all.
	BlastRadiusUnmeasuredReason string `json:"blast_radius_unmeasured_reason,omitempty"`
	// BlastRadiusLowerBoundReason, set while blast_radius_known is true, says
	// the recorded radius is a floor, as the live walk's is (blast.lower_bound).
	BlastRadiusLowerBoundReason string    `json:"blast_radius_lower_bound_reason,omitempty"`
	CoVeConcerns                []string  `json:"cove_concerns,omitempty"`
	SafetyBand                  string    `json:"safety_band,omitempty"`
	DecidedAt                   time.Time `json:"decided_at"`
	// Stale is true when the plan was decided under an older reasoning logic
	// version than the current one: summary and rationale are then empty, the
	// old text is under stale_summary and stale_rationale, and stale_reason
	// says which versions. requeued says a fresh decision was queued.
	Stale               bool   `json:"stale"`
	LogicVersion        string `json:"logic_version,omitempty"`
	CurrentLogicVersion string `json:"current_logic_version,omitempty"`
	StaleReason         string `json:"stale_reason,omitempty"`
	StaleSummary        string `json:"stale_summary,omitempty"`
	StaleRationale      string `json:"stale_rationale,omitempty"`
	Requeued            bool   `json:"requeued,omitempty"`
	NotRequeuedReason   string `json:"not_requeued_reason,omitempty"`
}

// impactResp is the "safe to fix" context: what depends on the resource, whether
// it looks unused, the evidence to check before acting, and where the fix lands.
type impactResp struct {
	Dependents int `json:"dependents"`
	// DependentsKnown is false when dependents could not be read in full:
	// dependents is then unmeasured, and must render as unknown, never as "none".
	DependentsKnown bool `json:"dependents_known"`
	// DependentsLowerBound: dependents is a floor ("at least N"), because the
	// resource type's dependents are only partly modelled or the read was cut.
	DependentsLowerBound bool `json:"dependents_lower_bound"`
	// DependentsUnknownReason, beside dependents_known false, says why when it
	// is the blast walk's reason (the resource is not in the graph yet).
	DependentsUnknownReason string           `json:"dependents_unknown_reason,omitempty"`
	Unused                  bool             `json:"unused"`
	Signals                 []string         `json:"signals,omitempty"`
	FixLocation             *fixLocationResp `json:"fix_location,omitempty"`
}

type fixLocationResp struct {
	Kind       string `json:"kind"`
	Repo       string `json:"repo,omitempty"`
	Confidence string `json:"confidence,omitempty"`
	Account    string `json:"account,omitempty"`
	Region     string `json:"region,omitempty"`
	Hint       string `json:"hint,omitempty"`
}

// Counts cover distinct observed endpoints. WorkloadRead covers every
// lineage (repository deployments, images and hosts), and is partial beside
// an InventoryGap.
type repositoryLineageResp struct {
	RepoRead     respond.LineageRead `json:"repo_read"`
	WorkloadRead respond.LineageRead `json:"workload_read"`
	Repositories int                 `json:"repositories_observed"`
	Workloads    int                 `json:"workloads_observed"`
	// DeployState is deployed, absent or unknown; absent only when every
	// container runtime has a workload inventory. InventoryGap says which does not.
	DeployState  string `json:"deploy_state"`
	InventoryGap string `json:"inventory_gap,omitempty"`
	// WithoutSBOM counts repositories whose dependency graph is off: they can
	// never be read, so a dependency on the package there is not covered. It is
	// omitted when the coverage read failed or was skipped, because the count is
	// then unknown, not zero.
	WithoutSBOM *int `json:"repositories_without_sbom,omitempty"`
	// SBOMRead and SBOMUnread count the repositories whose SBOM was and was
	// not read; omitted, like repositories_without_sbom, when coverage is unknown.
	SBOMRead   *int `json:"repositories_sbom_read,omitempty"`
	SBOMUnread *int `json:"repositories_sbom_unread,omitempty"`
	// WorkloadsRunning counts the workloads with runtime evidence (a fresh
	// runs_image or runs_package edge), unlike a repository deployment link.
	WorkloadsRunning int `json:"workloads_running"`
	// ExposureTier is the strongest internet exposure among the workloads,
	// present only when ExposureKnown: an unread lineage is unmeasured, never none.
	ExposureTier  string `json:"exposure_tier,omitempty"`
	ExposureKnown bool   `json:"exposure_known"`
}

type exposureResp struct {
	// InternetFacing reports confirmed public-access finding evidence on this resource.
	PeersKnown     bool `json:"peers_known"`
	InternetFacing bool `json:"internet_facing"`
	// PrivescPeerFinding is a current ciem_privesc finding on this resource.
	// False means none was found, never that the identity is unprivileged.
	PrivescPeerFinding bool `json:"privesc_peer_finding"`
	// PublicRepository is a public repository: its source is disclosed, which
	// is not internet exposure, so internet_facing stays false for it.
	PublicRepository bool `json:"public_repository"`
	// InternetReachable is the TRANSITIVE signal: the enrich pipeline's
	// internet-hops BFS (internal/app/enrich/sources_reach.go) found this
	// finding reachable from an internet-exposed asset within the
	// attacker-movement depth it computes, even though it is not itself
	// directly internet-facing. Deliberately separate from InternetFacing —
	// the two answer different questions and a responder needs both, not a
	// single flattened bit, so must_fix_reason ("reachable from an
	// internet-exposed asset (2 hops)") never contradicts this block. Read
	// off the finding's already-persisted must_fix_class/must_fix_reason (no
	// extra graph read).
	//
	// Null when it is not true and the resource's own exposure edges were not
	// read (edge_known false): false there would read as "not reachable".
	InternetReachable *bool `json:"internet_reachable"`
	// EdgeKnown is false when the resource's exposed_to_internet edges could
	// not be read: internet_facing false is then unmeasured, not "not exposed".
	// EdgeTier is the strongest tier the read found (confirmed, possible or
	// none), present only when EdgeKnown.
	EdgeKnown bool   `json:"edge_known"`
	EdgeTier  string `json:"edge_tier,omitempty"`
	// EdgeUnknownReason says why edge_known is false: a failed read, or a
	// resource no exposure rule grades (a security group), which is not one.
	EdgeUnknownReason string `json:"edge_unknown_reason,omitempty"`
	// MemberTier is, for a group no exposure rule grades, the strongest
	// exposure among its members (confirmed or possible): the evidence where's
	// exposure line rests on when the group itself has no edge.
	MemberTier string `json:"member_tier,omitempty"`
	// PublicAccess is the public-access verdict (asset.PublicAccessOf):
	// observed, possible, or absent for neither. The page's pills and badge
	// read it, so they say what the stored must-fix reason and score factor
	// say.
	PublicAccess string `json:"public_access,omitempty"`
	// PrivilegeTier is the CIEM privilege tier of an identity resource
	// (admin, can_escalate_to_admin, high, standard), or unknown when its
	// permissions were not fully read. Absent for a resource that is not an
	// identity. Only standard supports "not privileged".
	PrivilegeTier string `json:"privilege_tier,omitempty"`
}

type blastResp struct {
	Count int `json:"count"`
	// Known pairs with Count (not omitempty — false is the load-bearing
	// value): false means the LIVE walk this response was built from failed,
	// so Count is left at its zero value and the UI must render "unmeasured"
	// rather than a measured "0 reachable assets".
	Known bool `json:"known"`
	// UnmeasuredReason, only when known is false, says why the radius was not
	// measured when the graph does not walk the resource's type.
	UnmeasuredReason string `json:"unmeasured_reason,omitempty"`
	// LowerBound, only when known is true, says count is a floor: the walk
	// holds an AWS identity part of whose grants the graph does not model
	// (LowerBoundReason), so a small count is not "reaches little".
	LowerBound       bool   `json:"lower_bound"`
	LowerBoundReason string `json:"lower_bound_reason,omitempty"`
	// RiskKnown says graph_assets and top_reachable carry each asset's worst
	// finding score (max_score); false means it was not read, so every
	// max_score there is an unread 0 and top_reachable is empty.
	RiskKnown bool           `json:"risk_known"`
	ByType    map[string]int `json:"by_type,omitempty"`
	// CanAssume lists distinct privilege edges ("src -> dst"), at most 10;
	// CanAssumeTruncated says more were left out. CanAssumeRoles counts the
	// distinct roles they reach, over every edge: the "can assume N roles"
	// number, never the list's length.
	CanAssume          []string `json:"can_assume,omitempty"`
	CanAssumeRoles     int      `json:"can_assume_roles,omitempty"`
	CanAssumeTruncated bool     `json:"can_assume_truncated,omitempty"`
	Truncated          bool     `json:"truncated"`
	// GraphAssets and GraphEdges carry the raw BFS result so the finding-detail
	// page can render the blast-radius graph without a second API call.
	GraphAssets []blastAssetResp `json:"graph_assets,omitempty"`
	GraphEdges  []blastEdgeResp  `json:"graph_edges,omitempty"`
	// The two lists are bounded (the seed plus the highest-risk assets, and the
	// edges between them); the totals and per-type edge counts cover the whole walk.
	GraphAssetsTotal     int            `json:"graph_assets_total"`
	GraphEdgesTotal      int            `json:"graph_edges_total"`
	GraphEdgeCounts      map[string]int `json:"graph_edge_counts,omitempty"`
	GraphAssetsTruncated bool           `json:"graph_assets_truncated"`
	GraphEdgesTruncated  bool           `json:"graph_edges_truncated"`
	// TopReachable is the highest-risk reachable assets, at most maxTopReachable.
	TopReachable []blastAssetResp `json:"top_reachable,omitempty"`
}

// maxTopReachable bounds blast.top_reachable: the pack reads the top 5 reachable assets.
const maxTopReachable = 5

type blastAssetResp struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Type  string `json:"type,omitempty"`
	Score uint8  `json:"max_score"`
	// RiskUnknown: max_score is not the asset's risk (a container image's
	// findings sit on its packages), so it is unmeasured, never 0.
	RiskUnknown bool `json:"risk_unknown,omitempty"`
}

type blastEdgeResp struct {
	SrcID    string `json:"src_id"`
	DstID    string `json:"dst_id"`
	EdgeType string `json:"edge_type"`
}

type provenanceResp struct {
	Connector        string `json:"connector,omitempty"`
	AccountID        string `json:"account_id,omitempty"`
	Region           string `json:"region,omitempty"`
	Owner            string `json:"owner,omitempty"`
	Environment      string `json:"environment,omitempty"`
	AgeBucket        string `json:"age_bucket,omitempty"`
	SourceRepo       string `json:"source_repo,omitempty"`
	SourceConfidence string `json:"source_confidence,omitempty"`
	// SourceReason is why the deploying-repo link was graded below high.
	// SourceCandidates is how many repos hold the strongest link: 0 none, 1
	// source_repo, more than 1 an unresolved tie (source_repo is then empty).
	SourceReason          string `json:"source_reason,omitempty"`
	SourceCandidates      int    `json:"source_candidates"`
	SourceCandidatesKnown bool   `json:"source_candidates_known"`
	// ClassifiedEnvironment is the environment classifier's verdict on the
	// resource, which the safety band decides on; environment above carries
	// the same value. ClassifiedEnvironmentSource names the evidence.
	ClassifiedEnvironment       string `json:"classified_environment,omitempty"`
	ClassifiedEnvironmentSource string `json:"classified_environment_source,omitempty"`
	// EnvironmentNote says, when environment differs from the finding's
	// top-level one, which each describes (provenanceEnvironmentNote).
	EnvironmentNote string `json:"environment_note,omitempty"`
}

// provenanceEnvironmentNote labels a resource's own environment that differs
// from the finding's: the classifier read the resource alone ("unknown" for
// an image), while enrichment routes the finding from where the resource is
// used (the workloads that run it). Side by side and unlabelled, "unknown"
// and "prod" read as one payload contradicting itself.
func provenanceEnvironmentNote(resource, finding string) string {
	if resource == "" || finding == "" || resource == finding {
		return ""
	}
	return "the environment classifier's verdict on the resource itself; the finding's environment (" + finding +
		") is routed from where the resource is used"
}

type factorResp struct {
	Source    string `json:"source"`
	Points    int    `json:"points"`
	Floor     int    `json:"floor,omitempty"`
	Ceiling   int    `json:"ceiling,omitempty"`
	Suppress  bool   `json:"suppress,omitempty"`
	RootCause bool   `json:"root_cause,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

type peerResp struct {
	Type     string `json:"type"`
	CheckID  string `json:"check_id"`
	Title    string `json:"title,omitempty"`
	Severity string `json:"severity,omitempty"`
	Score    uint8  `json:"score"`
	// ScoreKnown false means the score is stale or was never measured.
	ScoreKnown bool   `json:"score_known"`
	ScoreBand  string `json:"score_band,omitempty"`
}

// Get returns the full context for one finding. Route: GET /api/findings/{id}.
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	fc, err := h.svc.Context(r.Context(), id)
	if errors.Is(err, finding.ErrNotFound) {
		errs.WriteHTTPError(w, errs.NotFound("finding not found"))
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Str("finding_id", id).Msg("get finding context failed")
		errs.WriteHTTPError(w, errs.Internal("failed to load finding"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, ToResponse(fc))
}

// enrichedTime maps the unset/sentinel enriched_at to nil so JSON omits it
// rather than serving a 1970 epoch that reads as a real enrichment. ClickHouse
// DateTime has no NULL, so a never-enriched row comes back as the epoch, not the
// Go zero time — the same convention finding.Resolved() uses.
func enrichedTime(t time.Time) *time.Time {
	if t.IsZero() || t.Year() <= 2000 {
		return nil
	}
	return &t
}

// ToResponse maps a finding's context to its wire shape.
func ToResponse(fc FindingContext) Response {
	f := fc.Finding
	out := Response{
		ID: f.ID, Source: f.Source, Type: f.Type, Severity: string(f.Severity),
		Title: f.Title, Description: f.Description, ResourceType: f.ResourceType,
		ResourceID: f.ResourceID, ResourceName: f.ResourceName, Region: f.Region,
		CheckID: f.CheckID, Remediation: f.Remediation, Score: f.Score,
		ScoreBand: f.ScoreBand, KnownExploited: f.KnownExploited, DetectedAt: f.DetectedAt,
		FirstDetectedAt: enrichedTime(f.FirstDetectedAt), LastRecordedAt: enrichedTime(f.LastRecordedAt),
		ResolvedAt: enrichedTime(f.ResolvedAt), ResolutionReason: f.ResolutionReason,
		FixTarget: f.FixTarget, Metadata: f.Metadata,
		EnrichmentState: f.EnrichmentStateAt(time.Now()), EnrichedAt: enrichedTime(f.EnrichedAt),
		MustFixClass: f.MustFixClass, MustFixReason: f.MustFixReasonShown(), SafetyClass: f.SafetyClass,
		MatchedURL: f.Metadata["matched_url"], Evidence: f.Metadata["evidence"],
		References: f.Metadata["references"],
		Narrative:  fc.Narrative,
		Where:      whereResponse(fc.Where),
		OwnerTeam:  f.OwnerTeam, OwnerSource: f.OwnerSource, OwnerConfidence: f.OwnerConfidence,
		Environment:       f.Environment,
		SuppressionKnown:  fc.SuppressionKnown,
		IsSuppressed:      fc.Suppression.Suppressed,
		ExceptionExpired:  fc.Suppression.Expired,
		ReasoningKnown:    fc.ReasoningKnown,
		ReasoningStatus:   fc.ReasoningStatus,
		FactorsKnown:      fc.FactorsKnown,
		NotesKnown:        fc.NotesKnown,
		ScoreLogicKnown:   fc.ScoreLogicKnown,
		Notes:             noteResponses(fc.Notes),
		CodeLinksKnown:    fc.CodeLinksKnown,
		CodeLinks:         codeLinkResponses(fc.CodeLinks),
		SupersessionKnown: fc.SupersessionKnown,
		SupersededBy:      fc.Supersession.SupersededBy,
		Supersedes:        fc.Supersession.Supersedes,
		Exposure: exposureResp{
			PeersKnown:         fc.Exposure.PeersKnown,
			InternetFacing:     fc.Exposure.InternetFacing,
			PrivescPeerFinding: fc.Exposure.PrivescPeer,
			PublicRepository:   fc.Exposure.PublicRepository,
			InternetReachable:  internetReachable(fc),
			EdgeKnown:          fc.Exposure.EdgeKnown,
			EdgeTier:           edgeTier(fc.Exposure),
			EdgeUnknownReason:  edgeUnknownReason(fc),
			MemberTier:         fc.Exposure.MemberTier,
			PublicAccess:       fc.Exposure.PublicAccess(),
			PrivilegeTier:      fc.PrivilegeTier,
		},
		Blast: blastResp{
			Count:              fc.Blast.Count,
			Known:              fc.Blast.Known,
			UnmeasuredReason:   fc.Blast.UnmeasuredReason,
			LowerBound:         fc.Blast.LowerBound != "",
			LowerBoundReason:   fc.Blast.LowerBound,
			RiskKnown:          fc.Blast.RiskKnown,
			ByType:             fc.Blast.ByType,
			CanAssume:          fc.Blast.CanAssume,
			CanAssumeRoles:     fc.Blast.CanAssumeRoles,
			CanAssumeTruncated: fc.Blast.CanAssumeTruncated,
			Truncated:          fc.Blast.Truncated,

			GraphAssetsTotal:     fc.Blast.GraphAssetsTotal,
			GraphEdgesTotal:      fc.Blast.GraphEdgesTotal,
			GraphEdgeCounts:      fc.Blast.GraphEdgeCounts,
			GraphAssetsTruncated: fc.Blast.GraphAssetsTruncated,
			GraphEdgesTruncated:  fc.Blast.GraphEdgesTruncated,
			TopReachable:         blastAssets(fc.Blast.TopReachable[:min(len(fc.Blast.TopReachable), maxTopReachable)]),
			GraphAssets:          blastAssets(fc.Blast.GraphAssets),
			GraphEdges: func() []blastEdgeResp {
				if len(fc.Blast.GraphEdges) == 0 {
					return nil
				}
				out := make([]blastEdgeResp, len(fc.Blast.GraphEdges))
				for i, e := range fc.Blast.GraphEdges {
					out[i] = blastEdgeResp{SrcID: e.SrcID, DstID: e.DstID, EdgeType: e.EdgeType}
				}
				return out
			}(),
		},
		Provenance: provenanceResp{
			Connector: fc.Provenance.Connector, AccountID: fc.Provenance.AccountID,
			Region: fc.Provenance.Region, Owner: fc.Provenance.Owner,
			Environment: fc.Provenance.Environment, AgeBucket: fc.Provenance.AgeBucket,
			SourceRepo: fc.Provenance.SourceRepo, SourceConfidence: fc.Provenance.SourceConfidence,
			SourceReason: fc.Provenance.SourceReason, SourceCandidates: fc.Provenance.SourceCandidates, SourceCandidatesKnown: fc.Provenance.SourceCandidatesKnown,
			ClassifiedEnvironment:       string(fc.Provenance.Env.Env),
			ClassifiedEnvironmentSource: fc.Provenance.Env.Source,
			EnvironmentNote:             provenanceEnvironmentNote(fc.Provenance.Environment, f.Environment),
		},
		Impact: impactResp{
			Dependents:      fc.Impact.Dependents,
			DependentsKnown: fc.Impact.DependentsKnown, DependentsLowerBound: fc.Impact.DependentsLowerBound,
			DependentsUnknownReason: fc.Impact.DependentsUnknownReason,
			Unused:                  fc.Impact.Unused,
			Signals:                 fc.Impact.Signals,
			FixLocation:             fixLocationResponse(fc.Impact.FixLocation),
		},
	}
	if sup := fc.Suppression; sup.Suppressed || sup.Expired {
		out.SuppressionExpiresAt = enrichedTime(sup.Suppression.ExpiresAt)
		out.SuppressionReason = sup.Suppression.Reason
		out.SuppressedBy = sup.Suppression.SuppressedBy
		out.SuppressedAt = enrichedTime(sup.Suppression.SuppressedAt)
		out.SuppressionReviewed = enrichedTime(sup.Suppression.LastReviewedAt)
		out.SuppressionReviewer = sup.Suppression.ReviewedBy
	}
	if fc.Reasoning != nil {
		out.Reasoning = &reasoningResp{
			ActionClass: fc.Reasoning.ActionClass, Summary: fc.Reasoning.Summary,
			Rationale: fc.Reasoning.Rationale, Outcome: fc.Reasoning.Outcome,
			ConfidenceBand: fc.Reasoning.ConfidenceBand, ConfidenceScore: fc.Reasoning.ConfidenceScore,
			EffectiveN: fc.Reasoning.EffectiveN, SampleCount: fc.Reasoning.SampleCount,
			BlastRadius: fc.Reasoning.BlastRadius, BlastRadiusKnown: fc.Reasoning.BlastRadiusKnown,
			BlastRadiusUnmeasuredReason: fc.Reasoning.BlastRadiusUnmeasuredReason,
			BlastRadiusLowerBoundReason: fc.Reasoning.BlastRadiusLowerBoundReason,
			CoVeConcerns:                fc.Reasoning.CoVeConcerns,
			SafetyBand:                  fc.Reasoning.SafetyBand, DecidedAt: fc.Reasoning.DecidedAt,
			Stale: fc.Reasoning.Stale, LogicVersion: fc.Reasoning.LogicVersion,
			CurrentLogicVersion: fc.Reasoning.CurrentLogicVersion, StaleReason: fc.Reasoning.StaleReason,
			StaleSummary: fc.Reasoning.StaleSummary, StaleRationale: fc.Reasoning.StaleRationale,
			Requeued: fc.Reasoning.Requeued, NotRequeuedReason: fc.Reasoning.NotRequeuedReason,
		}
	}
	out.FactorsAsOf = enrichedTime(fc.FactorsAsOf)
	if fc.ScoreLogicKnown && fc.ScoreLogic.Scored {
		stale := fc.ScoreLogic.Stale
		out.ScoreLogicVersion, out.ScoreLogicStale = fc.ScoreLogic.Version, &stale
	}
	for _, ft := range fc.Factors {
		out.Factors = append(out.Factors, factorResp{
			Source: ft.Source, Points: ft.Points, Floor: ft.Floor, Ceiling: ft.Ceiling,
			Suppress: ft.Suppress, RootCause: ft.RootCause, Detail: ft.Detail,
		})
	}
	for _, p := range fc.Peers {
		out.Peers = append(out.Peers, peerResp{Type: p.Type, CheckID: p.CheckID, Title: p.Title, Severity: string(p.Severity), Score: p.Score, ScoreKnown: p.ScoreKnown, ScoreBand: p.ScoreBand})
	}
	if sc := fc.SupplyChain; sc != nil {
		out.RepositoryLineage = &repositoryLineageResp{
			RepoRead: sc.RepoRead, WorkloadRead: sc.ReportedWorkloadRead(),
			Repositories: len(sc.RepoIDs), Workloads: len(sc.Workloads),
			DeployState: string(sc.State()), InventoryGap: sc.InventoryGap,
			WorkloadsRunning: sc.Running, ExposureKnown: sc.ExposureKnown,
		}
		if sc.ExposureKnown {
			out.RepositoryLineage.ExposureTier = sc.ExposureTier
		}
		if sc.SBOMKnown {
			n, read, unread := int(sc.SBOM.NotEnabled), int(sc.SBOM.Read), int(sc.SBOM.Unread)
			out.RepositoryLineage.WithoutSBOM = &n
			out.RepositoryLineage.SBOMRead, out.RepositoryLineage.SBOMUnread = &read, &unread
		}
	}

	return out
}

// internetReachable is the transitive exposure answer. Direct facing already
// implies reachable; the transitive bit stands on its own when must_fix_reason
// carries reachability evidence InternetFacing did not capture. Without either
// it is false only when the resource's exposure edges were read: nil otherwise.
func internetReachable(fc FindingContext) *bool {
	reachable := fc.Exposure.InternetFacing || transitivelyReachable(fc.Finding)
	if !reachable && !fc.Exposure.EdgeKnown {
		return nil
	}
	return &reachable
}

// edgeTier is the exposure edge tier, or "" when the edge read did not complete.
func edgeTier(e respond.ExposureFlags) string {
	if !e.EdgeKnown {
		return ""
	}
	return e.EdgeTier
}

// edgeUnknownReason is why the exposure edge read is unknown, in where's
// words, or "" when it is known or no exposure read applies (no resource, or
// a finding whose context never reads one): no reason was recorded, so none
// is claimed.
func edgeUnknownReason(fc FindingContext) string {
	if fc.Exposure.EdgeKnown || fc.Exposure.EdgeUnknown == "" || fc.Finding.ResourceID == "" {
		return ""
	}
	return exposureUnknownReason(fc.Exposure.EdgeUnknown, fc.Finding.ResourceType)
}

func blastAssets(refs []respond.AssetRef) []blastAssetResp {
	if len(refs) == 0 {
		return nil
	}
	out := make([]blastAssetResp, len(refs))
	for i, a := range refs {
		out[i] = blastAssetResp{ID: a.ID, Name: a.Name, Type: a.Type, Score: a.Score, RiskUnknown: a.ScoreUnknown}
	}
	return out
}

// fixLocationResponse maps the domain fix location to the wire shape, returning
// nil (omitted) when there is nothing to point at.
func fixLocationResponse(fl respond.FixLocation) *fixLocationResp {
	if fl.Kind == "" || fl.Kind == respond.FixUnknown {
		return nil
	}
	return &fixLocationResp{
		Kind: fl.Kind, Repo: fl.Repo, Confidence: fl.Confidence,
		Account: fl.Account, Region: fl.Region, Hint: fl.Hint,
	}
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}

type codeLinkResp struct {
	FindingID string `json:"finding_id"`
	Source    string `json:"source"`
	Repo      string `json:"repo"`
	Resource  string `json:"resource"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	Resolved  bool   `json:"resolved"`
}

func codeLinkResponses(links []CodeLink) []codeLinkResp {
	if len(links) == 0 {
		return nil
	}
	out := make([]codeLinkResp, 0, len(links))
	for _, l := range links {
		out = append(out, codeLinkResp(l))
	}
	return out
}

// requeueAllowed reports whether a read may queue a fresh decision for a
// stale plan, an LLM call: an admin's read, or a signed-in session's. An API
// key, an agent token or the synthetic BYPASS_AUTH user never spends one.
func requeueAllowed(ctx context.Context) bool {
	u, ok := auth.UserFromContext(ctx)
	if !ok || auth.BypassFromContext(ctx) {
		return false
	}
	if u.Role == auth.RoleAdmin {
		return true
	}
	_, key := auth.APIKeyFromContext(ctx)
	return !key
}
