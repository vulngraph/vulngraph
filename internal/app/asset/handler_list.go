package asset

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// AssetListResponse is a page of the Assets list on the wire, shared with
// the MCP list_assets tool.
type AssetListResponse struct {
	Items      []AssetRowResponse `json:"items"`
	NextCursor string             `json:"next_cursor,omitempty"`
	// Sort is the order the page is in: last_seen, name, risk or findings.
	Sort string `json:"sort"`
	// RankWindow and RankTruncated describe the finding store's ranking behind
	// a risk or findings order or a finding filter (kev, must_fix, risk_band,
	// min_risk): how many ranked resources it covered, and whether it stopped
	// at its window, the top 2000 of the type, else the kind, filtered
	// (RankScope; estate-wide with neither).
	RankWindow    *int `json:"rank_window,omitempty"`
	RankTruncated bool `json:"rank_truncated,omitempty"`
	// RankUnrankedTypes, beside a ranking, are the asset types it cannot rank
	// by their risk: a container image's findings sit on its packages
	// (RiskHeldByPackages), so its place in the order reflects only its own.
	RankUnrankedTypes []string `json:"rank_unranked_types,omitempty"`
	// ScanPartial: an environment filter read its bound before the page
	// filled; next_cursor continues, and a short page is not the end.
	ScanPartial bool `json:"scan_partial,omitempty"`
	// TailTruncated: the risk order's tail stopped at its depth bound with
	// more assets possibly matching (TailTruncatedReason says so).
	TailTruncated       bool   `json:"tail_truncated,omitempty"`
	TailTruncatedReason string `json:"tail_truncated_reason,omitempty"`
}

// AssetRowResponse is one row: the asset, and what explains it.
type AssetRowResponse struct {
	AssetResponse
	Kind Kind `json:"kind"`
	// AccountName is the account's name when its anchor row names it.
	AccountName string `json:"account_name,omitempty"`
	// ExposureKnown false means the exposure claims could not be read: an
	// absent exposure_tier is then unmeasured, not "no claim".
	ExposureKnown bool `json:"exposure_known"`
	// OwnerKnown false means the owner could not be resolved; owner is then
	// absent and that is not "unowned" (source none is).
	OwnerKnown bool `json:"owner_known"`
	// WhyKnown false means the worst finding could not be read; why is then
	// absent and that is not "no findings".
	WhyKnown  bool               `json:"why_known"`
	Why       *whyResponse       `json:"why,omitempty"`
	Footprint *FootprintResponse `json:"footprint,omitempty"`
	MatchedOn string             `json:"matched_on,omitempty"`
	Group     *groupResponse     `json:"group,omitempty"`
	Members   []AssetRowResponse `json:"members,omitempty"`
	// ExcludedRegion: its collecting connector's admin excluded the asset's
	// region, so the row is last known, not re-read and not retired.
	ExcludedRegion bool `json:"excluded_region,omitempty"`
	// AdvisoryCheckUnread: a package or github_repo row whose risk_known is
	// true covers its finding rollup only. Whether it, or its SBOM packages,
	// were checked against advisories is read on the single-asset read
	// (ApplyAdvisoryCheck), whose risk_known is false when they were not.
	AdvisoryCheckUnread bool `json:"advisory_check_unread,omitempty"`
}

type whyResponse struct {
	FindingID     string `json:"finding_id"`
	Title         string `json:"title"`
	CheckID       string `json:"check_id,omitempty"`
	Score         uint8  `json:"score"`
	KEV           bool   `json:"kev"`
	MustFixClass  string `json:"must_fix_class,omitempty"`
	MustFixReason string `json:"must_fix_reason,omitempty"`
	AnyKEV        bool   `json:"any_kev"`
	MustFixCount  int    `json:"must_fix_count"`
	Issues        int    `json:"issues"`
	IssuesAtLeast bool   `json:"issues_at_least"`
}

// FootprintResponse is where a package or image is, on the wire: counts of
// fresh locations, the running verdict and a few of the places. known false
// means unread, with its reason; the counts are then not measurements.
type FootprintResponse struct {
	Known         bool               `json:"known"`
	UnknownReason string             `json:"unknown_reason,omitempty"`
	Images        int                `json:"images"`
	Hosts         int                `json:"hosts"`
	Repos         int                `json:"repos"`
	Workloads     int                `json:"workloads"`
	RunningImages int                `json:"running_images"`
	Running       string             `json:"running"`
	RunningWhy    string             `json:"running_why,omitempty"`
	Top           []LocationResponse `json:"top"`
}

// LocationResponse is one place a package or image is.
type LocationResponse struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	Type string `json:"type"`
}

type groupResponse struct {
	Label         string   `json:"label"`
	Packages      []string `json:"packages"`
	Issues        int      `json:"issues"`
	IssuesKnown   bool     `json:"issues_known"`
	IssuesAtLeast bool     `json:"issues_at_least"`
}

// List returns a page of the Assets list. Route: GET /api/assets with the
// filters ParseListRequest reads. The inventory filters apply in every order;
// the ranked orders and finding filters are cut from the estate-wide ranking.
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	req, err := ParseListRequest(r.URL.Query())
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	}
	if h.list == nil {
		errs.WriteHTTPError(w, errs.Unavailable("the asset list is not available"))
		return
	}
	page, err := h.list.Page(r.Context(), req)
	if err != nil {
		if errs.HTTPStatus(ListProblem(err)) == http.StatusInternalServerError {
			log.FromContext(r.Context()).Error().Err(err).Msg("list assets failed")
		}
		errs.WriteHTTPError(w, ListProblem(err))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewListResponse(page, req))
}

// ListProblem maps a Lister.Page error to its RFC 9457 problem; nil for nil.
func ListProblem(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrCursorStale):
		return errs.Conflict("cursor_stale: the risk order was re-published since this cursor was cut; restart from the first page")
	case errors.Is(err, ErrCursorTooDeep):
		return errs.InvalidInput(CursorTooDeepDetail)
	case errors.Is(err, ErrBadCursor):
		return errs.InvalidInput("invalid cursor")
	case errors.Is(err, ErrRankUnavailable):
		return errs.Unavailable("sorting or filtering by findings needs the finding store, which is not available")
	case errors.Is(err, ErrFilterSetTooLarge):
		return errs.Unprocessable(FilterSetTooLargeDetail)
	case errors.Is(err, ErrRunningUnmeasured):
		var gap *RunningGapError
		if errors.As(err, &gap) {
			return errs.Unprocessable("running=no cannot be measured: " + gap.Gap)
		}
		return errs.Unprocessable("running=no cannot be measured")
	}
	return errs.Internal("failed to list assets")
}

// NewListResponse shapes a page for the wire.
func NewListResponse(p Page, req ListRequest) AssetListResponse {
	resp := AssetListResponse{Items: make([]AssetRowResponse, 0, len(p.Items)), NextCursor: p.NextCursor, ScanPartial: p.ScanPartial}
	if p.TailTruncated {
		resp.TailTruncated, resp.TailTruncatedReason = true, TailTruncatedDetail
	}
	if req.Rank != "" || req.Risk.Any() {
		window := p.RankWindow
		resp.RankWindow, resp.RankTruncated = &window, p.RankTruncated
		resp.RankUnrankedTypes = unrankedTypesListed(req.Filter)
	}
	switch {
	case req.Rank != "":
		resp.Sort = string(req.Rank)
	case req.Sort == SortName:
		resp.Sort = "name"
	default:
		resp.Sort = "last_seen"
	}
	for _, it := range p.Items {
		resp.Items = append(resp.Items, rowResponse(it, p.AccountNames))
	}
	return resp
}

// unrankedTypesListed is the PackageRiskTypes the filter's kind and type can
// list: a Code tab that lists no images says nothing about ranking them.
func unrankedTypesListed(f Filter) []string {
	var out []string
	for _, t := range PackageRiskTypes {
		if (f.Kind == "" || KindOf(t) == f.Kind) && (f.Type == "" || f.Type == t) {
			out = append(out, t)
		}
	}
	return out
}

func rowResponse(it ListedAsset, names map[string]string) AssetRowResponse {
	out := AssetRowResponse{
		AssetResponse: toAssetResponse(it.Asset, it.Risk, it.RiskKnown),
		Kind:          KindOf(it.Type), AccountName: names[it.AccountID],
		OwnerKnown: it.OwnerKnown, WhyKnown: it.TopKnown, MatchedOn: it.Match, ExposureKnown: it.ExposureKnown,
		ExcludedRegion: it.ExcludedRegion,
	}
	out.ExposureTier = it.Exposure
	out.AdvisoryCheckUnread = out.RiskKnown && advisoryCheckApplies(it.Type)
	if it.OwnerKnown {
		o := it.Owner
		out.Owner = &ownerResponse{Team: o.Team, Source: o.Source, Confidence: o.Confidence, Evidence: o.Evidence}
	}
	if t := it.Top; t != nil {
		out.Why = &whyResponse{
			FindingID: t.FindingID, Title: t.Title, CheckID: t.CheckID, Score: t.Score, KEV: t.KEV,
			MustFixClass: t.MustFixClass, MustFixReason: t.MustFixReason, AnyKEV: t.AnyKEV,
			MustFixCount: t.MustFixCount, Issues: t.Issues, IssuesAtLeast: t.IssuesCapped,
		}
	}
	if hasFootprint(it.Type) {
		out.Footprint = footprintFor(it)
	}
	if g := it.Group; g != nil {
		out.Group = &groupResponse{Label: g.Label, Packages: g.Packages, Issues: g.Issues, IssuesKnown: g.IssuesKnown, IssuesAtLeast: g.IssuesAtLeast}
		for _, m := range it.Members {
			out.Members = append(out.Members, rowResponse(m, names))
		}
	}
	return out
}

// footprintFor is the row's footprint; an unread one is known false with
// its reason, and its running state unknown, never zeros that read as
// "installed nowhere".
func footprintFor(it ListedAsset) *FootprintResponse {
	if !it.FootprintKnown || it.Footprint == nil {
		why := it.FootprintWhy
		if why == "" {
			why = "where it is installed was not read"
		}
		return &FootprintResponse{Known: false, UnknownReason: why, Running: string(RunningUnknown), RunningWhy: why, Top: []LocationResponse{}}
	}
	fp := it.Footprint
	out := &FootprintResponse{
		Known: true, Images: fp.Images, Hosts: fp.Hosts, Repos: fp.Repos, Workloads: fp.Workloads,
		RunningImages: fp.RunningImages, Running: string(fp.Running), RunningWhy: fp.RunningWhy,
		Top: make([]LocationResponse, 0, len(fp.Top)),
	}
	for _, l := range fp.Top {
		out.Top = append(out.Top, LocationResponse(l))
	}
	return out
}

// FacetsResponse is GET /api/assets/facets: the counts beside the filter
// chips, within ?kind= when given (Kind says which; "" is estate-wide). The
// kinds list, the tabs' counts, is always estate-wide. A dimension the counts
// cannot be read for cheaply is listed in unknown_counts, never shown as zero.
type FacetsResponse struct {
	Kind       Kind              `json:"kind"`
	Total      int               `json:"total"`
	Kinds      []kindFacet       `json:"kinds"`
	ByProvider map[string]int    `json:"by_provider"`
	ByType     map[string]int    `json:"by_type"`
	ByRegion   map[string]int    `json:"by_region"`
	Accounts   []accountFacet    `json:"accounts"`
	TagKeys    facetListResponse `json:"tag_keys"`
	Owners     facetListResponse `json:"owners"`
	Unknown    []string          `json:"unknown_counts"`
}

type kindFacet struct {
	ID         Kind   `json:"id"`
	Label      string `json:"label"`
	Definition string `json:"definition"`
	Count      int    `json:"count"`
}

type accountFacet struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Count int    `json:"count"`
}

type facetListResponse struct {
	Known     bool         `json:"known"`
	Truncated bool         `json:"truncated"`
	Items     []facetValue `json:"items"`
}

type facetValue struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// facetUnknownCounts are the filters with no cheap count: each is decided
// per asset (the environment classifier, the running verdict) or by the
// finding store's ranking.
var facetUnknownCounts = []string{"environment", "running", "kev", "must_fix", "risk_band", "seen_within"}

// Facets returns the filter counts. Route: GET /api/assets/facets.
func (h *Handler) Facets(w http.ResponseWriter, r *http.Request) {
	if h.list == nil {
		errs.WriteHTTPError(w, errs.Unavailable("the asset list is not available"))
		return
	}
	var kind Kind
	if raw := r.URL.Query().Get("kind"); raw != "" {
		k, ok := ParseKind(raw)
		if !ok {
			errs.WriteHTTPError(w, errs.InvalidInput("kind must be one of resource, code, software, identity"))
			return
		}
		kind = k
	}
	f, err := h.list.Facets(r.Context(), kind)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("asset facets failed")
		errs.WriteHTTPError(w, errs.Internal("failed to count assets"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewFacetsResponse(f))
}

// NewFacetsResponse shapes Facets for the wire. An empty provider is keyed
// ProviderUnattributed, the value ?provider= filters it by.
func NewFacetsResponse(f Facets) FacetsResponse {
	resp := FacetsResponse{
		Kind: f.Kind, Total: f.Total, ByType: f.ByType, ByRegion: f.ByRegion,
		ByProvider: NewSummaryResponse(Summary{ByProvider: f.ByProvider}).ByProvider,
		TagKeys:    facetList(f.TagKeys, f.TagKeysKnown, f.TagKeysTruncated),
		Owners:     facetList(f.Owners, f.OwnersKnown, f.OwnersTruncated),
		Unknown:    facetUnknownCounts,
	}
	for _, k := range KindInfos {
		resp.Kinds = append(resp.Kinds, kindFacet{ID: k.Kind, Label: k.Label, Definition: k.Definition, Count: f.ByKind[string(k.Kind)]})
	}
	for id, n := range f.ByAccount {
		if id == "" {
			continue
		}
		resp.Accounts = append(resp.Accounts, accountFacet{ID: id, Name: f.AccountNames[id], Count: n})
	}
	sort.Slice(resp.Accounts, func(i, j int) bool {
		a, b := resp.Accounts[i], resp.Accounts[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.ID < b.ID
	})
	if resp.Accounts == nil {
		resp.Accounts = []accountFacet{}
	}
	return resp
}

func facetList(vals []FacetCount, known, truncated bool) facetListResponse {
	out := facetListResponse{Known: known, Truncated: truncated, Items: make([]facetValue, 0, len(vals))}
	for _, v := range vals {
		out.Items = append(out.Items, facetValue(v))
	}
	return out
}

// TagValuesResponse is GET /api/assets/tag-values: one key's values.
type TagValuesResponse struct {
	Key       string       `json:"key"`
	Truncated bool         `json:"truncated"`
	Values    []facetValue `json:"values"`
}

// TagValues returns one tag key's most used values, for the tag filter's
// autocomplete, within ?kind= when set. Route: GET /api/assets/tag-values?key=K.
func (h *Handler) TagValues(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if strings.TrimSpace(key) == "" {
		errs.WriteHTTPError(w, errs.InvalidInput("key is required"))
		return
	}
	var kind Kind
	if raw := r.URL.Query().Get("kind"); raw != "" {
		k, ok := ParseKind(raw)
		if !ok {
			errs.WriteHTTPError(w, errs.InvalidInput("kind must be one of resource, code, software, identity"))
			return
		}
		kind = k
	}
	if h.list == nil {
		errs.WriteHTTPError(w, errs.Unavailable("the asset list is not available"))
		return
	}
	vals, truncated, err := h.list.TagValues(r.Context(), key, kind)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("asset tag values failed")
		errs.WriteHTTPError(w, errs.Internal("failed to read tag values"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewTagValuesResponse(key, vals, truncated))
}

// NewTagValuesResponse shapes one tag key's values for the wire.
func NewTagValuesResponse(key string, vals []FacetCount, truncated bool) TagValuesResponse {
	resp := TagValuesResponse{Key: key, Truncated: truncated, Values: make([]facetValue, 0, len(vals))}
	for _, v := range vals {
		resp.Values = append(resp.Values, facetValue(v))
	}
	return resp
}

// NewFootprintResponse shapes one asset's footprint as its list row does.
func NewFootprintResponse(fp Footprint) *FootprintResponse {
	return footprintFor(ListedAsset{Footprint: &fp, FootprintKnown: true})
}
