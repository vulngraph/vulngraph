package asset

import (
	"strconv"
	"time"
)

// The Drift view's wire shapes, shared by GET /api/drift/view and the
// summarize_drift MCP tool so both say the same thing in the same words.

// DriftViewResponse is the Drift view on the wire. since is the preset the
// window was read for (a lookback is rounded up to one). complete false means
// a kind held more than window_ceiling changes, or a read stopped making
// progress, and every count covers what was read: a lower bound, never the
// window's total.
type DriftViewResponse struct {
	Since          string                 `json:"since"`
	UnknownAccount int                    `json:"unknown_account"`
	Complete       bool                   `json:"complete"`
	WindowCeiling  int                    `json:"window_ceiling"`
	Scanned        int                    `json:"scanned"`
	Total          int                    `json:"total"`
	Hidden         int                    `json:"hidden"`
	ByKind         []DriftFacetResponse   `json:"by_kind"`
	Facets         DriftFacetsResponse    `json:"facets"`
	Groups         []DriftGroupResponse   `json:"groups"`
	GroupsTotal    int                    `json:"groups_total"`
	Events         []DriftViewEventWire   `json:"events"`
	EventsTotal    int                    `json:"events_total"`
	MuteHits       []DriftMuteHitResponse `json:"mute_hits"`
}

// DriftFacetResponse is one filter value and its count.
type DriftFacetResponse struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// DriftFacetsResponse holds each list filter's values.
type DriftFacetsResponse struct {
	Providers  []DriftFacetResponse `json:"providers"`
	Accounts   []DriftFacetResponse `json:"accounts"`
	Regions    []DriftFacetResponse `json:"regions"`
	AssetTypes []DriftFacetResponse `json:"asset_types"`
}

// DriftGroupResponse is one grouped row.
type DriftGroupResponse struct {
	Key             string     `json:"key"`
	Kind            DriftKind  `json:"kind"`
	AssetType       string     `json:"asset_type"`
	Provider        string     `json:"provider"`
	AccountID       string     `json:"account_id"`
	Region          string     `json:"region"`
	Pattern         string     `json:"pattern"`
	MuteMask        string     `json:"mute_mask"`
	MuteName        string     `json:"mute_name"`
	Count           int        `json:"count"`
	FindingsCount   int        `json:"findings_count"`
	FindingsUnknown int        `json:"findings_unknown"`
	MaxScore        int        `json:"max_score"`
	ScoreUnknown    int        `json:"score_unknown"`
	Hidden          int        `json:"hidden"`
	FirstDetected   time.Time  `json:"first_detected"`
	LastDetected    time.Time  `json:"last_detected"`
	Sample          DriftEvent `json:"sample"`
}

// DriftViewEventWire is a listed event and the mute that hides it.
type DriftViewEventWire struct {
	DriftEvent
	HiddenBy string `json:"hidden_by,omitempty"`
}

// DriftMuteHitResponse is how many of the window's changes a mute hides.
type DriftMuteHitResponse struct {
	ID     string `json:"id"`
	Hidden int    `json:"hidden"`
}

// DriftMuteResponse is one mute rule.
type DriftMuteResponse struct {
	ID        string    `json:"id"`
	Kind      DriftKind `json:"kind"`
	AssetType string    `json:"asset_type"`
	Provider  string    `json:"provider"`
	AccountID string    `json:"account_id"`
	Region    string    `json:"region"`
	Name      string    `json:"name"`
	NameMask  string    `json:"name_mask"`
	NameGlob  string    `json:"name_glob"`
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Expired   bool      `json:"expired"`
}

// DriftMutePreviewResponse is how many of the window's changes a mute would
// hide (GET /api/drift/mutes/preview, mute_drift with dry_run).
type DriftMutePreviewResponse struct {
	Since    string `json:"since"`
	Complete bool   `json:"complete"`
	Matches  int    `json:"matches"`
}

// ToDriftMutePreviewResponse shapes a preview for the wire.
func ToDriftMutePreviewResponse(p DriftMutePreview) DriftMutePreviewResponse {
	return DriftMutePreviewResponse{Since: sinceLabel(p.Since), Complete: p.Complete, Matches: p.Matches}
}

// sinceLabel is a preset lookback in whole hours, as since takes it (24h).
func sinceLabel(d time.Duration) string { return strconv.Itoa(int(d.Hours())) + "h" }

// DriftMuteListResponse is GET /api/drift/mutes.
type DriftMuteListResponse struct {
	Mutes []DriftMuteResponse `json:"mutes"`
}

func facetResponses(fs []DriftFacet) []DriftFacetResponse {
	out := make([]DriftFacetResponse, 0, len(fs))
	for _, f := range fs {
		out = append(out, DriftFacetResponse(f))
	}
	return out
}

// ToDriftViewResponse shapes a view for the wire.
func ToDriftViewResponse(v DriftView) DriftViewResponse {
	out := DriftViewResponse{
		Since: sinceLabel(v.Since), UnknownAccount: v.UnknownAccount, Complete: v.Complete, WindowCeiling: DriftWindowCeiling, Scanned: v.Scanned, Total: v.Total, Hidden: v.Hidden,
		ByKind: facetResponses(v.ByKind),
		Facets: DriftFacetsResponse{
			Providers: facetResponses(v.Providers), Accounts: facetResponses(v.Accounts),
			Regions: facetResponses(v.Regions), AssetTypes: facetResponses(v.AssetTypes),
		},
		Groups: make([]DriftGroupResponse, 0, len(v.Groups)), GroupsTotal: v.GroupsTotal,
		Events: make([]DriftViewEventWire, 0, len(v.Events)), EventsTotal: v.EventsTotal,
		MuteHits: make([]DriftMuteHitResponse, 0, len(v.MuteHits)),
	}
	for _, g := range v.Groups {
		out.Groups = append(out.Groups, DriftGroupResponse(g))
	}
	for _, e := range v.Events {
		out.Events = append(out.Events, DriftViewEventWire(e))
	}
	for _, h := range v.MuteHits {
		out.MuteHits = append(out.MuteHits, DriftMuteHitResponse(h))
	}
	return out
}

// ToDriftMuteResponse shapes a mute for the wire.
func ToDriftMuteResponse(m DriftMute, expired bool) DriftMuteResponse {
	return DriftMuteResponse{
		ID: m.ID, Kind: m.Kind, AssetType: m.AssetType, Provider: m.Provider, AccountID: m.AccountID,
		Region: m.Region, Name: m.Name, NameMask: m.NameMask, NameGlob: m.NameGlob, Reason: m.Reason, CreatedBy: m.CreatedBy,
		CreatedAt: m.CreatedAt, ExpiresAt: m.ExpiresAt, Expired: expired,
	}
}

// ToDriftMuteList shapes the mute list for the wire.
func ToDriftMuteList(ms []DriftMute, expired func(DriftMute) bool) DriftMuteListResponse {
	out := DriftMuteListResponse{Mutes: make([]DriftMuteResponse, 0, len(ms))}
	for _, m := range ms {
		out.Mutes = append(out.Mutes, ToDriftMuteResponse(m, expired(m)))
	}
	return out
}
