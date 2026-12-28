package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// AssetRisk is a resource's finding rollup, the measure of an asset's risk.
// The stored Asset.RiskScore is not: it is the graph's pre-propagation base
// score (a severity floor of 80/60 for critical/high, or a CIEM privesc
// score), 0 for an asset whose worst open finding is medium, so it is served
// as graph_base_score and never as a risk score.
type AssetRisk struct {
	Count    int
	MaxScore uint8
	Band     string
	// IncludesPackages says the findings on the packages an image ships are
	// rolled in (FoldPackageRisk). Without it an image's rollup is not its
	// risk (RiskHeldByPackages).
	IncludesPackages bool
	// Unscored counts the findings enrichment has not scored yet. When every
	// finding is unscored the rollup measures nothing (Unmeasured).
	Unscored int
	// LowerBound names why the package findings rolled in are a floor (a
	// package not matched or inventoried, a truncated package list): Count
	// and MaxScore are then at least, never the image's whole risk.
	LowerBound []string
}

// Unmeasured reports a rollup whose findings are all unscored: its MaxScore
// of 0 is no measurement, and an asset with only a never-enriched finding is
// not risk 0.
func (r AssetRisk) Unmeasured() bool { return r.Count > 0 && r.Unscored >= r.Count }

// UnscoredRiskReason is why risk_known is false for an asset whose open
// findings are all unscored.
const UnscoredRiskReason = "no open finding on it is scored yet, so its risk is unmeasured"

// RankedRisk pairs a resource id with its risk for the risk-sorted inventory.
type RankedRisk struct {
	ResourceID string
	AssetRisk
	HasKEV  bool
	MustFix bool
}

// RiskProvider supplies per-resource finding rollups. finding.Service implements
// it (adapted at wiring). Defined here with asset-local types so the asset domain
// stays decoupled from the finding package. nil disables risk display.
type RiskProvider interface {
	RiskByResource(ctx context.Context, ids []string) (map[string]AssetRisk, error)
	RiskiestResources(ctx context.Context, limit int) ([]RankedRisk, error)
}

type Handler struct {
	svc          *Service
	risk         RiskProvider
	list         *Lister
	ownerTagKeys []string // nil = DefaultOwnerTagKeys
	workloads    WorkloadReacher
	packageRisk  PackageRiskReader
	advisories   AdvisoryCheckReader
	reach        ReachReader
}

// WithInternetReach serves the graph's internet reach beside exposure_tier on
// the single-asset read (internet_reach). Without it the reach is
// not_measured: no graph engine is connected (ReadInternetReach).
func (h *Handler) WithInternetReach(r ReachReader) *Handler { h.reach = r; return h }

// WithAdvisoryChecks says on the single-asset read whether a package, or a
// repository's packages, were checked against advisories yet. Without it
// advisory_check is absent.
func (h *Handler) WithAdvisoryChecks(r AdvisoryCheckReader) *Handler { h.advisories = r; return h }

// WithPackageRisk rolls an image's package findings into its risk on the
// single-asset read. Without it an image's risk is served unmeasured.
func (h *Handler) WithPackageRisk(p PackageRiskReader) *Handler { h.packageRisk = p; return h }

// WorkloadReacher measures what a Kubernetes workload reaches through its
// pods, for the asset page. The workload's own row has no outgoing edges.
// ok is false for an asset that is not a workload. A failed read is an error,
// never an empty reach.
type WorkloadReacher interface {
	WorkloadReach(ctx context.Context, seed Asset, depth int, dir Direction) (br BlastRadius, pods int, ok bool, err error)
}

// WithWorkloadReach makes the page's "can reach" walk of a workload go through
// its pods. Without it a workload is walked like any other asset.
func (h *Handler) WithWorkloadReach(w WorkloadReacher) *Handler { h.workloads = w; return h }

func NewHandler(svc *Service, risk RiskProvider) *Handler { return &Handler{svc: svc, risk: risk} }

// WithLister serves the Assets page list, facets and tag values. Without it
// those routes answer 503.
func (h *Handler) WithLister(l *Lister) *Handler { h.list = l; return h }

// WithOwnerTagKeys sets the owner tag keys (OwnerTagKeys) — the same list the
// enrich worker stamps finding owners with, so the asset page and its findings
// name the same owner.
func (h *Handler) WithOwnerTagKeys(keys []string) *Handler { h.ownerTagKeys = keys; return h }

// AssetResponse is an asset on the wire: list rows, the single-asset read and
// the blast-radius assets.
type AssetResponse struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Provider  string `json:"provider"`
	Region    string `json:"region"`
	AccountID string `json:"account_id,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
	PublicIP  string `json:"public_ip,omitempty"`
	PrivateIP string `json:"private_ip,omitempty"`
	Domain    string `json:"domain,omitempty"`
	// GraphBaseScore is Asset.RiskScore, the graph's base score before
	// propagation: 80 for an open critical finding, 60 for high, or a CIEM
	// privilege-escalation score, otherwise 0. A 0 is not "no risk"; the
	// asset's risk is max_score.
	GraphBaseScore uint8 `json:"graph_base_score"`
	// RiskKnown is false when the finding rollup could not be read:
	// finding_count, max_score and risk_band are then unmeasured, never 0.
	RiskKnown bool `json:"risk_known"`
	// RiskUnknownReason says why risk_known is false when the cause is not a
	// failed read: a container image whose package findings were not rolled
	// in (PackageRiskReason).
	RiskUnknownReason string `json:"risk_unknown_reason,omitempty"`
	// RiskIncludesPackages: finding_count and max_score count the findings
	// on the packages the image ships (the single-asset read).
	RiskIncludesPackages bool `json:"risk_includes_packages,omitempty"`
	// RiskLowerBound: finding_count and max_score are at least, for the
	// RiskLowerBoundReasons: an image's package findings rolled in are a
	// floor, or a virtual machine's package CVEs were not all matchable
	// (HostRiskLowerBounds).
	RiskLowerBound        bool     `json:"risk_lower_bound,omitempty"`
	RiskLowerBoundReasons []string `json:"risk_lower_bound_reasons,omitempty"`
	// OwnFindingCount is a container image's own open findings: on a list
	// row, where its package findings are not rolled in (risk_known false),
	// and beside the rolled-in risk on the single-asset read (WithOwnFindings):
	// the count it is ranked by, which does not include its packages.
	OwnFindingCount *int              `json:"own_finding_count,omitempty"`
	FindingCount    int               `json:"finding_count"`
	MaxScore        uint8             `json:"max_score"`
	RiskBand        string            `json:"risk_band,omitempty"`
	Tags            map[string]string `json:"tags,omitempty"`
	Metadata        map[string]string `json:"metadata,omitempty"`
	LastSeen        time.Time         `json:"last_seen"`
	// AdvisoryCheck says whether a package, or a repository's SBOM packages,
	// were checked against advisories yet (single-asset read only).
	AdvisoryCheck *AdvisoryCheckResponse `json:"advisory_check,omitempty"`
	// Environment is ClassifyEnvironment's verdict: prod|staging|dev|unknown,
	// never omitted — "unknown" is a real answer. EnvironmentSource names the
	// evidence ("tag:env", "account_id", "conflict:tag", …); empty when unknown.
	Environment       Environment `json:"environment"`
	EnvironmentSource string      `json:"environment_source"`
	// Owner is ResolveOwnership's verdict, served on the single-asset read only
	// (it costs graph reads). Absent when resolution failed — a failed lookup is
	// not "unowned", which is an explicit source of "none".
	Owner *ownerResponse `json:"owner,omitempty"`
	// ExposureTier is the asset's internet exposure from its fresh
	// exposed_to_internet edges: confirmed|possible|none|unknown on the
	// single-asset read. List rows carry only a claim, confirmed or possible,
	// by the same rule; there an absent field is no claim, not "none". An
	// absent field never means "none".
	ExposureTier string `json:"exposure_tier,omitempty"`
	// ExposureUnknownReason, beside exposure_tier unknown on the single-asset
	// read, says why (ExposureUnknown): a failed read is only one of them, and
	// a row rewritten since the last sweep (rewritten) clears at the next.
	ExposureUnknownReason string `json:"exposure_unknown_reason,omitempty"`
	// InternetReach is the graph's internet reach, served beside ExposureTier
	// on the single-asset read only: exposure_tier none grades the asset's own
	// entry point, and an instance behind a load balancer the graph could not
	// resolve reads none there while its reach is not measured.
	InternetReach *InternetReachResponse `json:"internet_reach,omitempty"`
	// AdminKnown and IsAdmin are the CIEM admin signal of an AWS IAM role or
	// user (AdminVerdict). admin_known is set on every such asset; is_admin
	// only when admin_known is true, so an unknown principal never reads as
	// "not admin". Both are absent on every other asset.
	AdminKnown *bool `json:"admin_known,omitempty"`
	IsAdmin    *bool `json:"is_admin,omitempty"`
	// AdminDenies lists the narrow Denies an admin holds beside its grant (a
	// region lock, a CloudTrail guardrail); absent unless is_admin is true.
	AdminDenies string `json:"admin_denies,omitempty"`
	// AdminUnlessSCP is true beside admin_known false when only the unread
	// SCPs keep the verdict unknown (AdminUnlessSCP): admin policies, admin
	// unconfirmed. Absent otherwise.
	AdminUnlessSCP bool `json:"admin_unless_scp,omitempty"`
	// AdminGrant is true beside admin_known false when the principal's own
	// policies hold an admin-wide grant (AdminGrant): an unconfirmed admin,
	// SCP-gated when admin_unless_scp is also true. The identity census counts
	// unconfirmed admins by these same two stamps. Absent otherwise.
	AdminGrant bool `json:"admin_grant,omitempty"`
}

type ownerResponse struct {
	Team       string      `json:"team"`
	Source     OwnerSource `json:"source"`
	Confidence string      `json:"confidence,omitempty"`
	Evidence   string      `json:"evidence,omitempty"`
}

// SummaryResponse is the wire shape of GET /api/assets/summary, shared with
// the MCP get_asset_summary tool.
type SummaryResponse struct {
	Total      int            `json:"total"`
	ByProvider map[string]int `json:"by_provider"`
	ByType     map[string]int `json:"by_type"`
}

// riskFor returns the finding rollup per asset id and whether it was read. No
// risk provider, or a failed lookup, is known=false: the list still renders,
// but its rows say their risk is unmeasured instead of showing a 0.
func (h *Handler) riskFor(ctx context.Context, ids []string) (map[string]AssetRisk, bool) {
	if h.risk == nil {
		return map[string]AssetRisk{}, false
	}
	if len(ids) == 0 {
		return map[string]AssetRisk{}, true
	}
	risk, err := h.risk.RiskByResource(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset risk lookup failed; listing with risk unmeasured")
		return map[string]AssetRisk{}, false
	}
	return risk, true
}

func idsOf(assets []Asset) []string {
	ids := make([]string, len(assets))
	for i, a := range assets {
		ids[i] = a.ID
	}
	return ids
}

// Summary returns the inventory breakdown for the filter UI. Route:
// GET /api/assets/summary.
func (h *Handler) Summary(w http.ResponseWriter, r *http.Request) {
	s, err := h.svc.Summary(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("asset summary failed")
		errs.WriteHTTPError(w, errs.Internal("failed to summarize assets"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewSummaryResponse(s))
}

// NewSummaryResponse shapes a Summary for the wire. An empty provider is
// labelled ProviderUnattributed, the value ?provider= filters it by.
func NewSummaryResponse(s Summary) SummaryResponse {
	byProvider := make(map[string]int, len(s.ByProvider))
	for p, n := range s.ByProvider {
		if p == "" {
			p = ProviderUnattributed
		}
		byProvider[p] += n
	}
	return SummaryResponse{Total: s.Total, ByProvider: byProvider, ByType: s.ByType}
}

// Get returns one asset by ID. Route: GET /api/assets/{id}.
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, err := h.svc.GetInventory(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		errs.WriteHTTPError(w, errs.NotFound("asset not found"))
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Str("asset_id", id).Msg("get asset failed")
		errs.WriteHTTPError(w, errs.Internal("failed to load asset"))
		return
	}
	var owner *Ownership
	if o, err := h.svc.ResolveOwner(r.Context(), a, h.ownerTagKeys); err != nil {
		log.FromContext(r.Context()).Warn().Err(err).Str("asset_id", id).Msg("owner resolution failed; owner omitted")
	} else {
		owner = &o
	}
	tier, why, err := h.svc.ExposureAssess(r.Context(), a)
	if err != nil {
		log.FromContext(r.Context()).Warn().Err(err).Str("asset_id", id).Msg("exposure tier lookup failed; reported unknown")
	}
	risk, riskKnown := h.riskFor(r.Context(), []string{id})
	own := FoldPackageRisk(r.Context(), h.packageRisk, a, risk[id], riskKnown)
	resp := ApplyAdvisoryCheck(r.Context(), h.advisories, a, NewDetailResponse(a, own, riskKnown, owner, tier, why))
	resp = WithOwnFindings(resp, a, risk[id], riskKnown)
	resp.InternetReach = ReadInternetReach(r.Context(), h.reach, a.ID)
	writeJSON(r.Context(), w, http.StatusOK, resp)
}

// NewDetailResponse is the single-asset read, GET /api/assets/{id}, shared
// with the MCP get_asset_context tool: a with its finding risk (riskKnown false
// when it could not be read), its resolved owner (nil when resolution failed,
// which leaves owner out) and its exposure tier, with why an unknown tier is
// unknown (exposureWhy, Service.ExposureAssess).
func NewDetailResponse(a Asset, risk AssetRisk, riskKnown bool, owner *Ownership, exposureTier string, exposureWhy ExposureUnknown) AssetResponse {
	resp := toAssetResponse(a, risk, riskKnown)
	if owner != nil {
		resp.Owner = &ownerResponse{Team: owner.Team, Source: owner.Source, Confidence: owner.Confidence, Evidence: owner.Evidence}
	}
	resp.ExposureTier = exposureTier
	if exposureTier == ExposureTierUnknown {
		if exposureWhy == "" {
			exposureWhy = ExposureUnknownReadFailed
		}
		resp.ExposureUnknownReason = string(exposureWhy)
	}
	return resp
}

type changeResponse struct {
	Field     string `json:"field"`
	OldValue  string `json:"old_value"`
	NewValue  string `json:"new_value"`
	ChangedAt string `json:"changed_at"`
	// FirstRecorded marks a tag or metadata key no earlier sync recorded
	// (FirstRecorded): not evidence of a change to the resource.
	FirstRecorded bool `json:"first_recorded"`
}

// Changes returns an asset's per-field change history (drift timeline).
// Route: GET /api/assets/{id}/changes.
func (h *Handler) Changes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	changes, truncated, err := h.svc.ChangeLogPage(r.Context(), id, 100)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Str("asset_id", id).Msg("asset change log failed")
		errs.WriteHTTPError(w, errs.Internal("failed to load change history"))
		return
	}
	out := make([]changeResponse, len(changes))
	for i, c := range changes {
		out[i] = changeResponse{
			Field: c.Field, OldValue: c.OldValue, NewValue: c.NewValue,
			ChangedAt: c.ChangedAt.Format("2006-01-02T15:04:05Z"), FirstRecorded: FirstRecorded(c),
		}
	}
	// complete is false when a sweep's changes were not recorded (a
	// history_gap row): the rows older than it may not be current.
	writeJSON(r.Context(), w, http.StatusOK, map[string]any{"changes": out, "complete": HistoryComplete(changes), "truncated": truncated})
}

type blastRadiusResponse struct {
	SeedID    string `json:"seed_id"`
	MaxDepth  int    `json:"max_depth"`
	Truncated bool   `json:"truncated"`
	// ViaPods is the number of pods a workload's reach was taken through;
	// absent for every other asset.
	ViaPods *int            `json:"via_pods,omitempty"`
	Assets  []AssetResponse `json:"assets"`
	// Sentinels are the concept nodes the walk's edges end at (the internet,
	// the wildcard secret, data classes): drawn, never counted as assets.
	Sentinels []sentinelResponse `json:"sentinels"`
	Edges     []edgeResponse     `json:"edges"`
	// LowerBound is true when the assets are a floor of the reach: the walk
	// holds an identity part of whose grants the graph does not model, named
	// by LowerBoundReason. A short list then is not "reaches little".
	LowerBound       bool   `json:"lower_bound"`
	LowerBoundReason string `json:"lower_bound_reason,omitempty"`
	// Reachable is the count every surface states as the blast radius: the
	// assets walked, the seed and the sentinels not among them.
	Reachable int `json:"reachable"`
}

type sentinelResponse struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type edgeResponse struct {
	SrcID    string `json:"src_id"`
	DstID    string `json:"dst_id"`
	EdgeType string `json:"edge_type"`
}

// BlastRadius returns the assets reachable from an asset. Route:
// GET /api/assets/{id}/blast-radius?depth=N.
func (h *Handler) BlastRadius(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	depth := 0
	if raw := r.URL.Query().Get("depth"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			errs.WriteHTTPError(w, errs.InvalidInput("depth must be a non-negative integer"))
			return
		}
		depth = parsed
	}

	dir := ParseDirection(r.URL.Query().Get("direction"))
	br, viaPods, err := h.blast(r.Context(), id, depth, dir)
	if errors.Is(err, ErrNotFound) {
		errs.WriteHTTPError(w, errs.NotFound("asset not found"))
		return
	}
	if errors.Is(err, ErrWorkloadPods) || errors.Is(err, ErrWorkloadWalk) {
		log.FromContext(r.Context()).Error().Err(err).Str("asset_id", id).Msg("workload reach failed")
		errs.WriteHTTPError(w, errs.Unavailable(workloadReachDetail(err)))
		return
	}
	if reason := BlastUnwalkableReason(err); reason != "" {
		errs.WriteHTTPError(w, errs.Unprocessable("blast radius is unmeasured: "+reason))
		return
	}
	if reason := BlastStaleReason(err); reason != "" {
		// Unmeasured until a correlation sweep covers the seed, never an
		// empty radius.
		errs.WriteHTTPError(w, errs.Unavailable(reason))
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Str("asset_id", id).Msg("blast radius failed")
		errs.WriteHTTPError(w, errs.Internal("failed to compute blast radius"))
		return
	}

	resp := blastRadiusResponse{
		ViaPods: viaPods, SeedID: br.SeedID, MaxDepth: br.MaxDepth, Truncated: br.Truncated,
		Assets: []AssetResponse{}, Sentinels: []sentinelResponse{}, Edges: []edgeResponse{},
		LowerBound: br.LowerBound != "", LowerBoundReason: br.LowerBound,
		Reachable: br.ReachableCount(),
	}
	risk, riskKnown := h.riskFor(r.Context(), idsOf(br.Assets))
	for _, a := range br.Assets {
		resp.Assets = append(resp.Assets, toAssetResponse(a, risk[a.ID], riskKnown))
	}
	for _, a := range br.Sentinels {
		resp.Sentinels = append(resp.Sentinels, sentinelResponse{ID: a.ID, Type: a.Type})
	}
	for _, e := range br.Edges {
		resp.Edges = append(resp.Edges, edgeResponse{SrcID: e.SrcID, DstID: e.DstID, EdgeType: e.EdgeType})
	}
	writeJSON(r.Context(), w, http.StatusOK, resp)
}

// workloadReachDetail says which part of a workload's reach failed.
func workloadReachDetail(err error) string {
	switch {
	case errors.Is(err, ErrWorkloadWalk):
		return "this workload's reach could not be measured: walking its pods failed"
	case errors.Is(err, ErrWorkloadPods):
		return "this workload's reach could not be measured: its pods could not be read"
	}
	return "this workload's reach could not be measured"
}

// blast walks id in dir. A workload controller's outward or attack walk is the
// reach of its pods, taken BEFORE the attack walk's unwalkable gate: the
// controller row has no identity of its own, so walked as itself it is a sink
// and reads unmeasured on the page. Every other asset and direction is walked
// as itself.
func (h *Handler) blast(ctx context.Context, id string, depth int, dir Direction) (BlastRadius, *int, error) {
	if h.workloads != nil && (dir == DirOut || dir == DirAttack) {
		seed, err := h.svc.Get(ctx, id)
		if err != nil {
			return BlastRadius{}, nil, fmt.Errorf("blast: %w", err)
		}
		podDepth := depth
		if podDepth <= 0 {
			podDepth = graphschema.BlastDepthFor("k8s_pod") // each pod is walked as a pod seed
		}
		out, pods, ok, err := h.workloads.WorkloadReach(ctx, seed, podDepth, dir)
		if err != nil {
			return BlastRadius{}, nil, fmt.Errorf("blast: %w", err)
		}
		if ok {
			return out, &pods, nil
		}
	}
	br, err := h.svc.BlastRadiusDir(ctx, id, depth, dir)
	return br, nil, err
}

func toAssetResponse(a Asset, risk AssetRisk, riskKnown bool) AssetResponse {
	env := ClassifyEnvironment(a)
	resp := AssetResponse{
		Environment: env.Env, EnvironmentSource: env.Source,
		ID: a.ID, Name: a.Name, Type: a.Type, Provider: string(a.Provider),
		Region: a.Region, AccountID: a.AccountID, Endpoint: a.Endpoint,
		PublicIP: a.PublicIP, PrivateIP: a.PrivateIP, Domain: a.Domain,
		GraphBaseScore: a.RiskScore, RiskKnown: riskKnown,
		FindingCount: risk.Count, MaxScore: risk.MaxScore, RiskBand: risk.Band,
		Tags: a.Tags, Metadata: WireMetadata(a.Metadata), LastSeen: a.LastSeen,
	}
	resp.RiskIncludesPackages = riskKnown && risk.IncludesPackages
	// A rollup by an image's own id counts none of what it ships, and an
	// unscored finding's 0 is no score: either known 0 would rank as clean.
	if why := RiskUnmeasuredReason(a, risk); riskKnown && why != "" {
		resp.RiskKnown, resp.RiskUnknownReason = false, why
		if why == PackageRiskReason {
			// The image's own findings are read; they are what it is ranked
			// by, served apart from the risk they are not.
			own := risk.Count
			resp.OwnFindingCount = &own
		}
	}
	if !resp.RiskKnown {
		// Unmeasured, never a partial rollup that reads as a measurement.
		resp.FindingCount, resp.MaxScore, resp.RiskBand, resp.RiskIncludesPackages = 0, 0, "", false
	} else if resp.RiskIncludesPackages && len(risk.LowerBound) > 0 {
		resp.RiskLowerBound, resp.RiskLowerBoundReasons = true, risk.LowerBound
	} else if bounds := HostRiskLowerBounds(a); len(bounds) > 0 {
		resp.RiskLowerBound, resp.RiskLowerBoundReasons = true, bounds
	}
	if AdminSignalApplies(a) {
		isAdmin, known := AdminVerdict(a)
		resp.AdminKnown = &known
		if known {
			resp.IsAdmin = &isAdmin
		}
		if isAdmin {
			resp.AdminDenies = a.Metadata[MetaAdminDenies]
		}
		resp.AdminUnlessSCP = AdminUnlessSCP(a)
		resp.AdminGrant = AdminGrant(a)
	}
	return resp
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
