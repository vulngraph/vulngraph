package graphstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Bounds of one enrich-context request: one enrich page of resources
// (enrich.MaxBatchFindings), and the repository sets its supply-chain
// findings ask about.
const (
	EnrichContextMaxIDs      = 128
	EnrichContextMaxIDBytes  = 2 << 10
	EnrichContextMaxRepoSets = 32
	EnrichContextMaxRepoIDs  = maxQueryItems
)

var (
	// ErrGenerationMoved: the graph changed under a request, or since the
	// generation the request was pinned to, so its answers would mix two graphs.
	ErrGenerationMoved = errors.New("graphstore: graph generation moved")
	// ErrEngineNotReady: the graph has not completed its initial build.
	ErrEngineNotReady = errors.New("graphstore: graph not ready")
	// ErrOtherEngine: the request was pinned to another engine process, a
	// sibling replica behind the same address. Its graph has not moved, and
	// the replica that pinned it can still answer.
	ErrOtherEngine = errors.New("graphstore: pinned to another engine process")
)

// EnrichContextPin names the graph a page was read from: the engine
// process and its signal generation (SignalGeneration). A generation is only
// comparable within one engine process, so both must match.
type EnrichContextPin struct {
	Engine     string `json:"engine"`
	Generation uint64 `json:"generation"`
}

// EnrichContextRequest asks for everything one enrich page reads from the
// graph about its resources. Pin, when set, refuses an answer from any other
// graph (ErrGenerationMoved).
type EnrichContextRequest struct {
	IDs        []string          `json:"ids,omitempty"`
	BlastDepth int               `json:"blast_depth"`
	RepoSets   [][]string        `json:"repo_sets,omitempty"`
	Pin        *EnrichContextPin `json:"pin,omitempty"`
	// SignalsOnly skips the blast walk: each node's Blast is BlastStatusNotRead.
	// The asset page reads only reach, and a walk per page view would take
	// the enrich lane's time from enrichment.
	SignalsOnly bool `json:"signals_only,omitempty"`
}

// EnrichContextResponse is the page's graph context, every answer read from
// the one generation it names.
type EnrichContextResponse struct {
	EnrichContextPin
	BuiltAt time.Time             `json:"built_at"`
	Nodes   map[string]EnrichNode `json:"nodes"`
	Deploy  []EnrichDeploy        `json:"deploy"`
}

// EnrichNode is one resource's signals and blast count. SignalsError is set
// when the signal read failed, and Signals is then nil. A resource the graph
// does not hold has Signals.InternetHops = ReachUnknown, never zeros.
type EnrichNode struct {
	Signals      *WireSignals `json:"signals,omitempty"`
	SignalsError string       `json:"signals_error,omitempty"`
	Blast        EnrichBlast  `json:"blast"`
}

// WireSignals is NodeSignals on the wire.
type WireSignals struct {
	Exposed      bool `json:"exposed"`
	HasKEV       bool `json:"has_kev"`
	Exploitable  bool `json:"exploitable"`
	ToxicCombo   bool `json:"toxic_combo"`
	MaxScore     int  `json:"max_score"`
	PrivescCount int  `json:"privesc_count"`
	InternetHops int  `json:"internet_hops"`
	// ReachUnknownReason is NodeSignals.ReachUnknownReason.
	ReachUnknownReason string  `json:"reach_unknown_reason,omitempty"`
	CveID              string  `json:"cve_id,omitempty"`
	EPSSScore          float64 `json:"epss_score,omitempty"`
}

func wireSignals(s NodeSignals) *WireSignals {
	w := WireSignals(s)
	return &w
}

// NodeSignals converts back.
func (w WireSignals) NodeSignals() NodeSignals { return NodeSignals(w) }

// Blast count statuses (EnrichBlast.Status).
const (
	BlastStatusOK          = "ok"
	BlastStatusSeedMissing = "seed_missing"
	BlastStatusUnwalkable  = "unwalkable"
	BlastStatusError       = "error"
	// BlastStatusNotRead: the request asked for signals only (SignalsOnly).
	BlastStatusNotRead = "not_read"
)

// EnrichBlast is BlastRadiusMeasure's answer on the wire. A missing seed is
// its own status, never a count of 0.
type EnrichBlast struct {
	Status         string `json:"status"`
	Count          int    `json:"count,omitempty"`
	LowerBound     string `json:"lower_bound,omitempty"`
	UnwalkableType string `json:"unwalkable_type,omitempty"`
	UnwalkableWhy  string `json:"unwalkable_why,omitempty"`
	Error          string `json:"error,omitempty"`
}

// Measure converts back to BlastRadiusMeasure's return values.
func (b EnrichBlast) Measure() (int, string, error) {
	switch b.Status {
	case BlastStatusOK:
		return b.Count, b.LowerBound, nil
	case BlastStatusSeedMissing:
		return 0, "", fmt.Errorf("BlastRadiusMeasure: remote: %w", ErrBlastSeedMissing)
	case BlastStatusUnwalkable:
		return 0, "", fmt.Errorf("BlastRadiusMeasure: remote: %w", &asset.BlastUnwalkableError{Type: b.UnwalkableType, Why: b.UnwalkableWhy})
	}
	return 0, "", fmt.Errorf("BlastRadiusMeasure: remote engine: %s", b.Error)
}

func enrichBlast(n int, lowerBound string, err error) EnrichBlast {
	var ue *asset.BlastUnwalkableError
	switch {
	case err == nil:
		return EnrichBlast{Status: BlastStatusOK, Count: n, LowerBound: lowerBound}
	case errors.Is(err, ErrBlastSeedMissing):
		return EnrichBlast{Status: BlastStatusSeedMissing}
	case errors.As(err, &ue):
		return EnrichBlast{Status: BlastStatusUnwalkable, UnwalkableType: ue.Type, UnwalkableWhy: ue.Why}
	}
	return EnrichBlast{Status: BlastStatusError, Error: err.Error()}
}

// EnrichDeploy is DeployedWorkloadExposed's answer for one repository set.
type EnrichDeploy struct {
	Deployed bool   `json:"deployed"`
	Exposed  bool   `json:"exposed"`
	Error    string `json:"error,omitempty"`
}

// EnrichContext answers req from one graph generation: it reads the
// generation before and after, and reads again once if a rebuild or signal
// refresh landed in between. engine names this process for the pin.
func (s *Service) EnrichContext(ctx context.Context, engine string, req EnrichContextRequest) (EnrichContextResponse, error) {
	for range 2 {
		gen, ready := s.SignalGeneration()
		if !ready {
			return EnrichContextResponse{}, ErrEngineNotReady
		}
		if p := req.Pin; p != nil && p.Engine != engine {
			return EnrichContextResponse{}, fmt.Errorf("EnrichContext: pinned to engine %s, this is %s: %w", p.Engine, engine, ErrOtherEngine)
		}
		if p := req.Pin; p != nil && p.Generation != gen {
			return EnrichContextResponse{}, fmt.Errorf("EnrichContext: pinned to %s/%d, serving %s/%d: %w", p.Engine, p.Generation, engine, gen, ErrGenerationMoved)
		}
		resp := s.enrichContextAt(ctx, req)
		if err := ctx.Err(); err != nil {
			return EnrichContextResponse{}, fmt.Errorf("EnrichContext: %w", err)
		}
		if after, _ := s.SignalGeneration(); after == gen {
			resp.EnrichContextPin = EnrichContextPin{Engine: engine, Generation: gen}
			resp.BuiltAt = s.LastBuiltAt()
			return resp, nil
		}
		if req.Pin != nil {
			break
		}
	}
	return EnrichContextResponse{}, fmt.Errorf("EnrichContext: %w", ErrGenerationMoved)
}

func (s *Service) enrichContextAt(ctx context.Context, req EnrichContextRequest) EnrichContextResponse {
	resp := EnrichContextResponse{Nodes: make(map[string]EnrichNode, len(req.IDs)), Deploy: make([]EnrichDeploy, len(req.RepoSets))}
	for _, id := range req.IDs {
		var node EnrichNode
		if sig, err := s.TryNodeSignals(ctx, id); err != nil {
			node.SignalsError = err.Error()
		} else {
			node.Signals = wireSignals(sig)
		}
		if req.SignalsOnly {
			node.Blast = EnrichBlast{Status: BlastStatusNotRead}
		} else {
			node.Blast = enrichBlast(s.BlastRadiusMeasure(ctx, id, req.BlastDepth))
		}
		resp.Nodes[id] = node
	}
	for i, repos := range req.RepoSets {
		deployed, exposed, err := s.DeployedWorkloadExposed(ctx, repos)
		resp.Deploy[i] = EnrichDeploy{Deployed: deployed, Exposed: exposed}
		if err != nil {
			resp.Deploy[i] = EnrichDeploy{Error: err.Error()}
		}
	}
	return resp
}

// BlastWalkRequest asks for one retained-adjacency walk (WalkBlast).
type BlastWalkRequest struct {
	SeedID   string `json:"seed_id"`
	MaxDepth int    `json:"max_depth"`
	MaxNodes int    `json:"max_nodes"`
}

// BlastWalkResponse is a BlastWalk on the wire, with the generation it was
// walked on. Assets carry only what the retained adjacency holds.
type BlastWalkResponse struct {
	EnrichContextPin
	BuiltAt   time.Time   `json:"built_at"`
	Outcome   string      `json:"outcome"`
	Depth     int         `json:"depth"`
	StopDepth int         `json:"stop_depth,omitempty"`
	Assets    []WireAsset `json:"assets,omitempty"`
	Sentinels []WireAsset `json:"sentinels,omitempty"`
	Edges     []WireEdge  `json:"edges,omitempty"`
	MaxDepth  int         `json:"max_depth,omitempty"`
	Truncated bool        `json:"truncated,omitempty"`
}

// WireAsset is the part of an asset the retained adjacency holds
// (assetFromMeta).
type WireAsset struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Type      string `json:"type"`
	Provider  string `json:"provider,omitempty"`
	AccountID string `json:"account_id,omitempty"`
	Region    string `json:"region,omitempty"`
	RiskScore uint8  `json:"risk_score,omitempty"`
}

// WireEdge is the part of an edge the retained adjacency holds.
type WireEdge struct {
	SrcID    string `json:"src"`
	DstID    string `json:"dst"`
	EdgeType string `json:"type"`
}

// BlastWalkMaxNodes bounds a walk asked over the RPC, and so its response.
const BlastWalkMaxNodes = 500

// BlastWalkWire walks req on the served graph, reading the generation before
// and after as EnrichContext does. The walk is in memory and bounded by
// BlastWalkMaxNodes; ctx's deadline is checked before and after each attempt,
// so an answer past it is a timeout, not a late reply its caller has given up on.
func (s *Service) BlastWalkWire(ctx context.Context, engine string, req BlastWalkRequest) (BlastWalkResponse, error) {
	maxNodes := req.MaxNodes
	if maxNodes <= 0 || maxNodes > BlastWalkMaxNodes {
		maxNodes = BlastWalkMaxNodes
	}
	for range 2 {
		if err := ctx.Err(); err != nil {
			return BlastWalkResponse{}, fmt.Errorf("BlastWalkWire: %w", err)
		}
		gen, _ := s.SignalGeneration()
		w := WalkBlast(s, req.SeedID, req.MaxDepth, maxNodes)
		if err := ctx.Err(); err != nil {
			return BlastWalkResponse{}, fmt.Errorf("BlastWalkWire: %w", err)
		}
		if after, _ := s.SignalGeneration(); after == gen {
			resp := wireWalk(w)
			resp.EnrichContextPin = EnrichContextPin{Engine: engine, Generation: gen}
			resp.BuiltAt = s.LastBuiltAt()
			return resp, nil
		}
	}
	return BlastWalkResponse{}, fmt.Errorf("BlastWalkWire: %w", ErrGenerationMoved)
}

func wireWalk(w BlastWalk) BlastWalkResponse {
	r := w.Radius
	return BlastWalkResponse{
		Outcome: string(w.Outcome), Depth: w.Depth, StopDepth: w.StopDepth,
		Assets: wireAssets(r.Assets), Sentinels: wireAssets(r.Sentinels), Edges: wireEdges(r.Edges),
		MaxDepth: r.MaxDepth, Truncated: r.Truncated,
	}
}

// Walk converts back. seedID is the walk's seed, which a radius carries.
func (r BlastWalkResponse) Walk(seedID string) BlastWalk {
	w := BlastWalk{Outcome: BlastWalkOutcome(r.Outcome), Depth: r.Depth, StopDepth: r.StopDepth}
	if w.Outcome == BlastWalkComplete || w.Outcome == BlastWalkTruncated {
		w.Radius = asset.BlastRadius{
			SeedID: seedID, Assets: assetsOf(r.Assets), Edges: edgesOf(r.Edges), Sentinels: assetsOf(r.Sentinels),
			MaxDepth: r.MaxDepth, Truncated: r.Truncated,
		}
	}
	return w
}

func wireAssets(in []asset.Asset) []WireAsset {
	if len(in) == 0 {
		return nil
	}
	out := make([]WireAsset, len(in))
	for i, a := range in {
		out[i] = WireAsset{ID: a.ID, Name: a.Name, Type: a.Type, Provider: string(a.Provider), AccountID: a.AccountID, Region: a.Region, RiskScore: a.RiskScore}
	}
	return out
}

func assetsOf(in []WireAsset) []asset.Asset {
	if len(in) == 0 {
		return nil
	}
	out := make([]asset.Asset, len(in))
	for i, a := range in {
		out[i] = asset.Asset{ID: a.ID, Name: a.Name, Type: a.Type, Provider: asset.Provider(a.Provider), AccountID: a.AccountID, Region: a.Region, RiskScore: a.RiskScore}
	}
	return out
}

func wireEdges(in []asset.Edge) []WireEdge {
	if len(in) == 0 {
		return nil
	}
	out := make([]WireEdge, len(in))
	for i, e := range in {
		out[i] = WireEdge{SrcID: e.SrcID, DstID: e.DstID, EdgeType: e.EdgeType}
	}
	return out
}

func edgesOf(in []WireEdge) []asset.Edge {
	if len(in) == 0 {
		return nil
	}
	out := make([]asset.Edge, len(in))
	for i, e := range in {
		out[i] = asset.Edge{SrcID: e.SrcID, DstID: e.DstID, EdgeType: e.EdgeType}
	}
	return out
}
