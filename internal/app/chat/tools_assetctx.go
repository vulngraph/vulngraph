package chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/assetctx"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/llm"
)

// Dependencies of the asset-context tools (consumer-defined interfaces).
type (
	// ResourceResolver resolves an identifier to the one live asset it names,
	// by exact match; an ambiguous or unknown identifier is an error.
	// alertctx.Service implements it.
	ResourceResolver interface {
		ResolveOne(ctx context.Context, identifier string) (asset.Asset, alertctx.Match, error)
	}
	// Investigator assembles the investigation bundle for a resolved asset.
	// assetctx.Service implements it.
	Investigator interface {
		Investigate(ctx context.Context, a asset.Asset, m alertctx.Match, maxBlastRadius int) map[string]any
	}
	// AssetSearcher searches the asset inventory. asset.Service implements it.
	AssetSearcher interface {
		List(ctx context.Context, f asset.Filter) ([]asset.Asset, error)
	}
	// FindingContextReader assembles one finding's full context.
	// findingctx.Service implements it.
	FindingContextReader interface {
		Context(ctx context.Context, id string) (findingctx.FindingContext, error)
	}
	// FindingAnnotator attaches each finding's suppression standing.
	// assetctx.Service implements it.
	FindingAnnotator interface {
		Annotate(ctx context.Context, fs []finding.Finding) []assetctx.FindingView
	}
)

// assetTools holds the optional dependencies of the asset-context tools; each
// tool is offered only when its dependency is set.
type assetTools struct {
	resolver    ResourceResolver
	investigate Investigator
	search      AssetSearcher
	findingCtx  FindingContextReader
	annotate    FindingAnnotator // nil => list_findings rows report suppression_known=false
}

// Caps shared with the MCP tools of the same names.
const (
	defaultInvestigateBlast = 20
	maxInvestigateBlast     = 50
	maxInvestigateFindings  = 25
	defaultSearchAssets     = 10
	maxSearchAssets         = 50
)

// WithInvestigation enables investigate_resource.
func (s *Service) WithInvestigation(r ResourceResolver, inv Investigator) *Service {
	s.assetTools.resolver, s.assetTools.investigate = r, inv
	return s
}

// WithAssetSearch enables search_assets.
func (s *Service) WithAssetSearch(a AssetSearcher) *Service {
	s.assetTools.search = a
	return s
}

// WithFindingContext enables get_finding_context.
func (s *Service) WithFindingContext(f FindingContextReader) *Service {
	s.assetTools.findingCtx = f
	return s
}

// WithFindingAnnotator attaches suppression standing to list_findings rows.
func (s *Service) WithFindingAnnotator(a FindingAnnotator) *Service {
	s.assetTools.annotate = a
	return s
}

// assetToolDefs returns the asset-context tools whose dependency is wired.
func (s *Service) assetToolDefs() []llm.Tool {
	var tools []llm.Tool
	if s.assetTools.resolver != nil && s.assetTools.investigate != nil {
		tools = append(tools, llm.Tool{
			Name: "investigate_resource",
			Description: "Investigation context for ONE resource: asset details, its highest-scoring findings (compact rows, " +
				"with the number read: at least that many when findings_count_at_least is true) with suppression standing, the blast radius (reachable assets as id, name, type and risk score), and a summary. Accepts an asset ID, IP, EC2 instance ID, ARN or hostname, " +
				"resolved by exact match only; an identifier that matches several assets or none is an error — use " +
				"search_assets, then call again with the exact asset id. Also returns the asset's notes (context only; " +
				"status proposed = unconfirmed). findings_known / suppression_known / notes_known / " +
				"blast_radius_known false means NOT MEASURED, never 'none' or 'not suppressed'. Start here for a question " +
				"about one named resource.",
			InputSchema: toolSchema{
				Properties: map[string]any{
					"identifier":       map[string]any{"type": "string", "description": "IP, instance ID, ARN, hostname, or internal asset ID"},
					"max_blast_radius": map[string]any{"type": "integer", "description": "Max blast radius assets to return (default 20, at most 50)."},
				},
				Required: []string{"identifier"},
			}.object(),
		})
	}
	if s.assetTools.search != nil {
		tools = append(tools, llm.Tool{
			Name: "search_assets",
			Description: "Search for assets by any identifier: IP address, hostname, EC2 instance ID, ARN, resource type, or free text. " +
				"Returns matching assets with their risk scores. Use it to find the exact asset id before investigate_resource.",
			InputSchema: toolSchema{
				Properties: map[string]any{
					"query": map[string]any{"type": "string", "description": "IP, hostname, ARN, instance ID, or free text"},
					"type":  map[string]any{"type": "string", "description": "Optional asset type filter (ec2_instance, s3_bucket, iam_role, etc.)."},
					"limit": map[string]any{"type": "integer", "description": "Max results (default 10, max 50)."},
				},
				Required: []string{"query"},
			}.object(),
		})
	}
	if s.assetTools.findingCtx != nil {
		tools = append(tools, llm.Tool{
			Name: "get_finding_context",
			Description: "Full context for one finding: the reasoning decision, blast radius, provenance (who owns it, where it was " +
				"deployed from), the score-factor breakdown, its suppression standing, its notes (context only; status proposed = unconfirmed; NotesKnown false = not read), and peer findings on the same resource. " +
				"Use it to judge whether a finding is real and what it can reach.",
			InputSchema: toolSchema{
				Properties: map[string]any{
					"finding_id": map[string]any{"type": "string", "description": "The finding id, as returned by list_findings or investigate_resource."},
				},
				Required: []string{"finding_id"},
			}.object(),
		})
	}
	return tools
}

func (s *Service) toolInvestigateResource(ctx context.Context, inputJSON string) (string, bool) {
	if s.assetTools.resolver == nil || s.assetTools.investigate == nil {
		return "investigate_resource is not available", true
	}
	var in struct {
		Identifier     string `json:"identifier"`
		MaxBlastRadius int    `json:"max_blast_radius"`
	}
	if err := json.Unmarshal([]byte(inputJSON), &in); err != nil {
		return fmt.Sprintf("invalid input: %v", err), true
	}
	if in.Identifier == "" {
		return "identifier is required", true
	}
	a, m, err := s.assetTools.resolver.ResolveOne(ctx, in.Identifier)
	switch {
	case errors.Is(err, alertctx.ErrAmbiguous), errors.Is(err, alertctx.ErrUnresolved):
		return fmt.Sprintf("investigate_resource: %q matches no single asset (%v); use search_assets to find the exact asset id", in.Identifier, err), true
	case errors.Is(err, alertctx.ErrEmptyIdentfier):
		return "identifier is required", true
	case err != nil:
		return fmt.Sprintf("investigate_resource error: %v", err), true
	}
	maxBR := in.MaxBlastRadius
	if maxBR <= 0 {
		maxBR = defaultInvestigateBlast
	}
	if maxBR > maxInvestigateBlast {
		maxBR = maxInvestigateBlast
	}
	out, _ := json.Marshal(compactInvestigation(s.assetTools.investigate.Investigate(ctx, a, m, maxBR)))
	return string(out), false
}

func (s *Service) toolSearchAssets(ctx context.Context, inputJSON string) (string, bool) {
	if s.assetTools.search == nil {
		return "search_assets is not available", true
	}
	var in struct {
		Query string `json:"query"`
		Type  string `json:"type"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal([]byte(inputJSON), &in); err != nil {
		return fmt.Sprintf("invalid input: %v", err), true
	}
	if in.Query == "" {
		return "query is required", true
	}
	if in.Limit <= 0 {
		in.Limit = defaultSearchAssets
	}
	if in.Limit > maxSearchAssets {
		in.Limit = maxSearchAssets
	}
	results, err := s.assetTools.search.List(ctx, asset.Filter{Search: in.Query, Type: in.Type, Limit: in.Limit})
	if err != nil {
		return fmt.Sprintf("search_assets error: %v", err), true
	}
	rows := make([]map[string]any, 0, len(results))
	for _, a := range results {
		rows = append(rows, map[string]any{
			"id":         a.ID,
			"name":       a.Name,
			"type":       a.Type,
			"provider":   a.Provider,
			"region":     a.Region,
			"risk_score": a.RiskScore,
			"public_ip":  a.PublicIP,
			"private_ip": a.PrivateIP,
		})
	}
	out, _ := json.Marshal(map[string]any{"assets": rows, "count": len(rows)})
	return string(out), false
}

func (s *Service) toolGetFindingContext(ctx context.Context, inputJSON string) (string, bool) {
	if s.assetTools.findingCtx == nil {
		return "get_finding_context is not available", true
	}
	var in struct {
		FindingID string `json:"finding_id"`
	}
	if err := json.Unmarshal([]byte(inputJSON), &in); err != nil {
		return fmt.Sprintf("invalid input: %v", err), true
	}
	if in.FindingID == "" {
		return "finding_id is required", true
	}
	fc, err := s.assetTools.findingCtx.Context(ctx, in.FindingID)
	switch {
	case errors.Is(err, finding.ErrNotFound):
		return fmt.Sprintf("no finding with id %q", in.FindingID), true
	case err != nil:
		return fmt.Sprintf("get_finding_context error: %v", err), true
	}
	out, _ := json.Marshal(fc)
	return string(out), false
}

// compactFinding is the list_findings row: enough to pick a finding and judge
// its standing, without the description, remediation or metadata a full record
// carries. get_finding_context has the depth.
type compactFinding struct {
	ID              string    `json:"id"`
	Source          string    `json:"source"`
	Title           string    `json:"title"`
	Severity        string    `json:"severity"`
	Score           uint8     `json:"score"`
	ScoreBand       string    `json:"score_band"`
	ResourceType    string    `json:"resource_type"`
	ResourceID      string    `json:"resource_id"`
	ResourceName    string    `json:"resource_name"`
	MustFixClass    string    `json:"must_fix_class"`
	MustFixReason   string    `json:"must_fix_reason"`
	OwnerTeam       string    `json:"owner_team"`
	Environment     string    `json:"environment"`
	KnownExploited  bool      `json:"known_exploited"`
	FirstDetectedAt time.Time `json:"first_detected_at"`
	// SuppressionKnown false: is_suppressed and exception_expired are absent,
	// not false.
	SuppressionKnown bool  `json:"suppression_known"`
	IsSuppressed     *bool `json:"is_suppressed,omitempty"`
	ExceptionExpired *bool `json:"exception_expired,omitempty"`
}

func (s *Service) compactFindings(ctx context.Context, fs []finding.Finding) []compactFinding {
	var views []assetctx.FindingView
	if s.assetTools.annotate != nil {
		views = s.assetTools.annotate.Annotate(ctx, fs)
	} else {
		views = assetctx.Unmeasured(fs)
	}
	return compactViews(views)
}

func compactViews(views []assetctx.FindingView) []compactFinding {
	out := make([]compactFinding, len(views))
	for i, v := range views {
		out[i] = compactFinding{
			ID: v.ID, Source: v.Source, Title: v.Title, Severity: string(v.Severity),
			Score: v.Score, ScoreBand: v.ScoreBand,
			ResourceType: v.ResourceType, ResourceID: v.ResourceID, ResourceName: v.ResourceName,
			MustFixClass: v.MustFixClass, MustFixReason: v.MustFixReason,
			OwnerTeam: v.OwnerTeam, Environment: v.Environment,
			KnownExploited: v.KnownExploited, FirstDetectedAt: v.FirstDetectedAt,
			SuppressionKnown: v.SuppressionKnown, IsSuppressed: v.IsSuppressed, ExceptionExpired: v.ExceptionExpired,
		}
	}
	return out
}

// compactBlastAsset is a blast-radius row: enough to name the asset and judge
// its weight; investigate it by id for the rest.
type compactBlastAsset struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	RiskScore uint8  `json:"risk_score"`
}

// compactInvestigation bounds the investigation bundle for the model: the
// highest-scoring findings as list_findings rows with the number read (a lower
// bound when findings_count_at_least is set, which passes through), the
// blast-radius assets as compact rows, and an edge count in place of the edge
// list. Every other key (the *_known flags and reasons, notes, resolution,
// summary) passes through unchanged.
func compactInvestigation(bundle map[string]any) map[string]any {
	out := make(map[string]any, len(bundle)+3)
	for k, v := range bundle {
		out[k] = v
	}
	if views, ok := bundle["findings"].([]assetctx.FindingView); ok {
		ranked := append([]assetctx.FindingView(nil), views...)
		sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].Score > ranked[j].Score })
		out["findings_total"] = len(ranked)
		out["findings_truncated"] = len(ranked) > maxInvestigateFindings
		if len(ranked) > maxInvestigateFindings {
			ranked = ranked[:maxInvestigateFindings]
		}
		out["findings"] = compactViews(ranked)
	}
	if assets, ok := bundle["blast_radius_assets"].([]asset.Asset); ok {
		rows := make([]compactBlastAsset, len(assets))
		for i, a := range assets {
			rows[i] = compactBlastAsset{ID: a.ID, Name: a.Name, Type: a.Type, RiskScore: a.RiskScore}
		}
		out["blast_radius_assets"] = rows
	}
	if edges, ok := bundle["blast_radius_edges"].([]asset.Edge); ok {
		delete(out, "blast_radius_edges")
		out["blast_radius_edge_count"] = len(edges)
	}
	return out
}
