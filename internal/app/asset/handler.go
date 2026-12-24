package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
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
}

// RankedRisk pairs a resource id with its risk for the risk-sorted inventory.
type RankedRisk struct {
	ResourceID string
	AssetRisk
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
	ownerTagKeys []string // nil = DefaultOwnerTagKeys
	workloads    WorkloadReacher
}

// WorkloadReacher measures what a Kubernetes workload reaches through its
// pods, for the asset page. The workload's own row has no outgoing edges.
// ok is false for an asset that is not a workload. A failed read is an error,
// never an empty reach.
type WorkloadReacher interface {
	WorkloadReach(ctx context.Context, seed Asset, depth int) (br BlastRadius, pods int, ok bool, err error)
}

// WithWorkloadReach makes the page's "can reach" walk of a workload go through
// its pods. Without it a workload is walked like any other asset.
func (h *Handler) WithWorkloadReach(w WorkloadReacher) *Handler { h.workloads = w; return h }

func NewHandler(svc *Service, risk RiskProvider) *Handler { return &Handler{svc: svc, risk: risk} }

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
	RiskKnown    bool              `json:"risk_known"`
	FindingCount int               `json:"finding_count"`
	MaxScore     uint8             `json:"max_score"`
	RiskBand     string            `json:"risk_band,omitempty"`
	Tags         map[string]string `json:"tags,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	LastSeen     time.Time         `json:"last_seen"`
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
	// single-asset read ("unknown" when the edges could not be read). List rows
	// carry only a claim, confirmed or possible, by the same rule; there an
	// absent field is no claim, not "none". An absent field never means
	// "none".
	ExposureTier string `json:"exposure_tier,omitempty"`
}

type ownerResponse struct {
	Team       string      `json:"team"`
	Source     OwnerSource `json:"source"`
	Confidence string      `json:"confidence,omitempty"`
	Evidence   string      `json:"evidence,omitempty"`
}

type assetPage struct {
	Items      []AssetResponse `json:"items"`
	NextCursor string          `json:"next_cursor,omitempty"`
}

// SummaryResponse is the wire shape of GET /api/assets/summary, shared with
// the MCP get_asset_summary tool.
type SummaryResponse struct {
	Total      int            `json:"total"`
	ByProvider map[string]int `json:"by_provider"`
	ByType     map[string]int `json:"by_type"`
}

// List returns a filtered, paginated page of assets. Route:
// GET /api/assets?provider&type&region&account_id&q&cursor&limit&sort.
// sort=risk returns the assets carrying findings, worst-score first (the triage
// view) — otherwise the keyset-paginated inventory, each row enriched with its
// finding rollup so the danger of a row is visible without opening it.
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, err := ParseListFilter(q)
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	}
	if q.Get("sort") == "risk" {
		// The risk view is a single ranked page over the whole estate — it is built
		// from RiskiestResources, not from the inventory query, so NONE of the
		// inventory filters reach it. Reject rather than silently drop them: a
		// filter that appears to apply but doesn't is worse than an error on a
		// security tool.
		if bad := unsupportedRiskParams(q); len(bad) > 0 {
			errs.WriteHTTPError(w, errs.InvalidInput(
				"sort=risk ranks the whole estate and ignores inventory filters; remove "+
					strings.Join(bad, ", ")+" or drop sort=risk"))
			return
		}
		h.listByRisk(w, r)
		return
	}
	minRisk, err := parseMinRisk(q)
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	}
	if minRisk > 0 && f.MinScore > 0 {
		errs.WriteHTTPError(w, errs.InvalidInput("min_risk and min_score are different scores; use one"))
		return
	}
	if minRisk > 0 {
		ids, problem := h.idsAtRisk(r.Context(), minRisk)
		if problem != nil {
			errs.WriteHTTPError(w, problem)
			return
		}
		if len(ids) == 0 {
			writeJSON(r.Context(), w, http.StatusOK, assetPage{Items: []AssetResponse{}})
			return
		}
		f.IDIn = ids
	}

	assets, err := h.svc.List(r.Context(), f)
	if errors.Is(err, ErrBadCursor) {
		errs.WriteHTTPError(w, errs.InvalidInput("invalid cursor"))
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("list assets failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list assets"))
		return
	}

	risk, riskKnown := h.riskFor(r.Context(), idsOf(assets))
	claims := h.exposureClaims(r.Context(), idsOf(assets))
	page := assetPage{Items: make([]AssetResponse, len(assets))}
	for i, a := range assets {
		page.Items[i] = toAssetResponse(a, risk[a.ID], riskKnown)
		page.Items[i].ExposureTier = claims[a.ID]
	}
	// A full page means there may be more — emit a resume cursor.
	limit := f.Limit
	if limit <= 0 || limit > assetPageLimit {
		limit = assetPageLimit
	}
	if len(assets) == limit {
		page.NextCursor = EncodeCursor(assets[len(assets)-1])
	}
	writeJSON(r.Context(), w, http.StatusOK, page)
}

// ParseListFilter validates the query of GET /api/assets and builds the
// inventory Filter. A malformed value is an error, never an ignored parameter:
// the caller trusts that the page it got is the page it asked for. It runs
// before the sort=risk branch so both views reject the same bad input.
func ParseListFilter(q url.Values) (Filter, error) {
	if sort := q.Get("sort"); sort != "" && sort != "risk" {
		return Filter{}, errors.New("sort must be risk")
	}
	f := Filter{
		Provider:  q.Get("provider"),
		Type:      q.Get("type"),
		Region:    q.Get("region"),
		AccountID: q.Get("account_id"),
		Search:    q.Get("q"),
		Cursor:    q.Get("cursor"),
	}
	if raw := q.Get("exposed"); raw != "" {
		exposed, err := strconv.ParseBool(raw)
		if err != nil {
			return Filter{}, errors.New("exposed must be true or false")
		}
		f.Exposed = exposed
	}
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return Filter{}, errors.New("limit must be a non-negative integer")
		}
		f.Limit = n
	}
	if raw := q.Get("min_score"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return Filter{}, errors.New("min_score must be a non-negative integer")
		}
		f.MinScore = n
	}
	return f, nil
}

// minRiskIDLimit bounds the assets a min_risk filter may select: the filter is
// the id set of every resource scoring at least min_risk, bound into the
// inventory query.
const minRiskIDLimit = 2000

// parseMinRisk reads min_risk, the floor on the finding risk (max_score) the
// list shows as each asset's risk. 0 is no filter.
func parseMinRisk(q url.Values) (uint8, error) {
	raw := q.Get("min_risk")
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 100 {
		return 0, errors.New("min_risk must be an integer from 0 to 100")
	}
	return uint8(n), nil
}

// idsAtRisk returns the resources whose finding risk is at least minRisk:
// the head of the worst-first ranking. More of them than the filter can bind
// is an error, never a page cut short.
func (h *Handler) idsAtRisk(ctx context.Context, minRisk uint8) ([]string, error) {
	if h.risk == nil {
		return nil, errs.Unavailable("min_risk needs the finding risk, which is not available")
	}
	ranked, err := h.risk.RiskiestResources(ctx, minRiskIDLimit+1)
	if err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("min_risk: riskiest resources failed")
		return nil, errs.Internal("failed to read finding risk")
	}
	var ids []string
	for _, rr := range ranked {
		if rr.MaxScore < minRisk {
			break
		}
		ids = append(ids, rr.ResourceID)
	}
	if len(ids) > minRiskIDLimit {
		return nil, errs.Unprocessable(fmt.Sprintf(
			"more than %d resources have a risk of %d or more; raise min_risk, or use sort=risk for the worst-first ranking",
			minRiskIDLimit, minRisk))
	}
	return ids, nil
}

// riskIgnoredParams are the query parameters the inventory list honours and the
// risk view cannot. Kept next to Filter's construction above so a new filter
// can't be added to one path and silently dropped by the other.
var riskIgnoredParams = []string{
	"provider", "type", "region", "account_id", "q", "exposed", "min_score", "min_risk", "cursor",
}

// unsupportedRiskParams returns which inventory filters were sent alongside
// sort=risk, in a stable order (the error message is user-facing). An empty or
// explicitly-false value is not a filter, so `exposed=false` passes.
func unsupportedRiskParams(q url.Values) []string {
	var bad []string
	for _, p := range riskIgnoredParams {
		v := q.Get(p)
		if v == "" || v == "false" || v == "0" {
			continue
		}
		bad = append(bad, p)
	}
	return bad
}

// listByRisk returns the assets that carry findings, worst-score first — the
// triage view. The risky set is a small fraction of the inventory,
// so it is a single ranked page, not keyset-paginated.
//
// The ranking comes from the finding store and the rows from ByIDs, so neither
// half passes through inventoryReadCond — this is the one UI-facing asset read
// whose liveness gate has to be applied in Go, via LiveIDs (which embeds the
// same EphemeralLivenessCond, so "live" means one thing everywhere). Without it
// the triage view is where dead pods reappear: a finding on a pod deleted weeks
// ago outranks live infrastructure, and every asset row still exists to back it.
func (h *Handler) listByRisk(w http.ResponseWriter, r *http.Request) {
	if h.risk == nil {
		writeJSON(r.Context(), w, http.StatusOK, assetPage{Items: []AssetResponse{}})
		return
	}
	ranked, err := h.risk.RiskiestResources(r.Context(), assetPageLimit)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("riskiest resources failed")
		errs.WriteHTTPError(w, errs.Internal("failed to rank assets by risk"))
		return
	}
	ids := make([]string, len(ranked))
	for i, rr := range ranked {
		ids[i] = rr.ResourceID
	}
	assets, err := h.svc.ByIDs(r.Context(), ids)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("load risky assets failed")
		errs.WriteHTTPError(w, errs.Internal("failed to load risky assets"))
		return
	}
	byID := make(map[string]Asset, len(assets))
	for _, a := range assets {
		byID[a.ID] = a
	}
	// Drop corpses and IaC declarations, so this view answers the same question
	// about "what exists" as the inventory list does. A LiveIDs failure degrades
	// to the unfiltered ranking rather than 500ing: showing a stale row is bad,
	// hiding the triage queue outright is worse.
	if live, err := h.svc.LiveIDs(r.Context(), ids); err != nil {
		log.FromContext(r.Context()).Warn().Err(err).
			Msg("asset: risk view liveness filter failed; ranking may include deleted resources")
	} else {
		liveSet := make(map[string]struct{}, len(live))
		for _, id := range live {
			liveSet[id] = struct{}{}
		}
		for id, a := range byID {
			_, ok := liveSet[id]
			if !ok || isNonInventoryType(a.Type) {
				delete(byID, id)
			}
		}
	}
	// Emit in the ranked order; skip ids that have findings but no asset row
	// (e.g. a resource collected only as a finding target).
	page := assetPage{Items: make([]AssetResponse, 0, len(ranked))}
	claims := h.exposureClaims(r.Context(), ids)
	for _, rr := range ranked {
		a, ok := byID[rr.ResourceID]
		if !ok {
			continue
		}
		resp := toAssetResponse(a, rr.AssetRisk, true)
		resp.ExposureTier = claims[a.ID]
		page.Items = append(page.Items, resp)
	}
	writeJSON(r.Context(), w, http.StatusOK, page)
}

// exposureClaims is the exposure claim per listed asset. A failed read leaves
// every row without one, which the list shows as no claim: it never reads as
// "not exposed", which only the single-asset read can say.
func (h *Handler) exposureClaims(ctx context.Context, ids []string) map[string]string {
	claims, err := h.svc.ExposureClaims(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset: list exposure claims unreadable; rows show no exposure claim")
		return nil
	}
	return claims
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
	tier, err := h.svc.ExposureTier(r.Context(), a)
	if err != nil {
		log.FromContext(r.Context()).Warn().Err(err).Str("asset_id", id).Msg("exposure tier lookup failed; reported unknown")
	}
	risk, riskKnown := h.riskFor(r.Context(), []string{id})
	writeJSON(r.Context(), w, http.StatusOK, NewDetailResponse(a, risk[id], riskKnown, owner, tier))
}

// NewDetailResponse is the single-asset read, GET /api/assets/{id}, shared
// with the MCP get_asset_context tool: a with its finding risk (riskKnown false
// when it could not be read), its resolved owner (nil when resolution failed,
// which leaves owner out) and its exposure tier.
func NewDetailResponse(a Asset, risk AssetRisk, riskKnown bool, owner *Ownership, exposureTier string) AssetResponse {
	resp := toAssetResponse(a, risk, riskKnown)
	if owner != nil {
		resp.Owner = &ownerResponse{Team: owner.Team, Source: owner.Source, Confidence: owner.Confidence, Evidence: owner.Evidence}
	}
	resp.ExposureTier = exposureTier
	return resp
}

type changeResponse struct {
	Field     string `json:"field"`
	OldValue  string `json:"old_value"`
	NewValue  string `json:"new_value"`
	ChangedAt string `json:"changed_at"`
}

// Changes returns an asset's per-field change history (drift timeline).
// Route: GET /api/assets/{id}/changes.
func (h *Handler) Changes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	changes, err := h.svc.ChangeLog(r.Context(), id, 100)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Str("asset_id", id).Msg("asset change log failed")
		errs.WriteHTTPError(w, errs.Internal("failed to load change history"))
		return
	}
	out := make([]changeResponse, len(changes))
	for i, c := range changes {
		out[i] = changeResponse{
			Field: c.Field, OldValue: c.OldValue, NewValue: c.NewValue,
			ChangedAt: c.ChangedAt.Format("2006-01-02T15:04:05Z"),
		}
	}
	writeJSON(r.Context(), w, http.StatusOK, map[string]any{"changes": out})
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
	br, err := h.svc.BlastRadiusDir(r.Context(), id, depth, dir)
	if errors.Is(err, ErrNotFound) {
		errs.WriteHTTPError(w, errs.NotFound("asset not found"))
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

	var viaPods *int
	if br, viaPods, err = h.throughPods(r.Context(), br, depth, dir); err != nil {
		log.FromContext(r.Context()).Error().Err(err).Str("asset_id", id).Msg("workload reach failed")
		errs.WriteHTTPError(w, errs.Unavailable(workloadReachDetail(err)))
		return
	}

	resp := blastRadiusResponse{
		ViaPods: viaPods, SeedID: br.SeedID, MaxDepth: br.MaxDepth, Truncated: br.Truncated,
		Assets: []AssetResponse{}, Sentinels: []sentinelResponse{}, Edges: []edgeResponse{},
		LowerBound: br.LowerBound != "", LowerBoundReason: br.LowerBound,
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

// throughPods replaces a workload's own (empty) outgoing walk with the reach of
// its pods. Every other asset and direction is returned as walked.
func (h *Handler) throughPods(ctx context.Context, br BlastRadius, depth int, dir Direction) (BlastRadius, *int, error) {
	if h.workloads == nil || dir != DirOut || len(br.Assets) == 0 {
		return br, nil, nil
	}
	if depth <= 0 {
		depth = graphschema.BlastDepthFor("k8s_pod") // each pod is walked as a pod seed
	}
	out, pods, ok, err := h.workloads.WorkloadReach(ctx, br.Assets[0], depth)
	if err != nil {
		return BlastRadius{}, nil, fmt.Errorf("throughPods: %w", err)
	}
	if !ok {
		return br, nil, nil
	}
	return out, &pods, nil
}

func toAssetResponse(a Asset, risk AssetRisk, riskKnown bool) AssetResponse {
	env := ClassifyEnvironment(a)
	return AssetResponse{
		Environment: env.Env, EnvironmentSource: env.Source,
		ID: a.ID, Name: a.Name, Type: a.Type, Provider: string(a.Provider),
		Region: a.Region, AccountID: a.AccountID, Endpoint: a.Endpoint,
		PublicIP: a.PublicIP, PrivateIP: a.PrivateIP, Domain: a.Domain,
		GraphBaseScore: a.RiskScore, RiskKnown: riskKnown,
		FindingCount: risk.Count, MaxScore: risk.MaxScore, RiskBand: risk.Band,
		Tags: a.Tags, Metadata: WireMetadata(a.Metadata), LastSeen: a.LastSeen,
	}
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
