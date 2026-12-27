package explore

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/graphquery"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Budgets — a query can never become an unbounded ClickHouse sweep.
const (
	defaultMaxNodes = 500
	hardMaxNodes    = 2000
	defaultMaxEdges = 2000
	hardMaxEdges    = 5000
	maxHopsPerStep  = 5
	// maxTraverseSteps bounds the Neighbors calls one spec can make
	// (steps x hops). The UI library and the package queries use at most two.
	maxTraverseSteps = 5
)

// DeletionVerifier excludes proven-deleted identities without treating an
// unobserved identity as absent. The asset service also verifies reappearance.
type DeletionVerifier interface {
	VerifyDeletedAssets(context.Context, []string) (map[string]bool, error)
}

// Repo is the graph storage the engine reads. CHRepo implements it.
type Repo interface {
	// MatchSeed returns up to limit assets matching the seed selector.
	MatchSeed(ctx context.Context, m NodeMatch, limit int) ([]Node, error)
	// Neighbors returns the edges leaving/entering the given node IDs (filtered
	// by edgeTypes/direction), in stored src→dst orientation, and the asset nodes
	// at the far end. truncated reports that an engine-side bound cut the answer
	// short, so callers never present a partial neighbourhood as complete.
	Neighbors(ctx context.Context, ids, edgeTypes []string, dir Direction) (edges []Edge, nodes []Node, truncated bool, err error)
}

// Translator turns natural language into a query spec. internal/reason
// implements it with the configured LLM provider; it is optional (the query engine works without it).
type Translator interface {
	Translate(ctx context.Context, nl string) (GraphQuerySpec, error)
}

// CypherTranslator converts natural language to a raw Cypher query.
// reason.CypherTranslator implements this; nil disables the NL Cypher endpoint.
type CypherTranslator interface {
	TranslateToCypher(ctx context.Context, nl string) (CypherTranslation, error)
}

// ErrTranslateUnavailable is returned by Translate when no translator is wired
// (e.g. no LLM provider configured).
var ErrTranslateUnavailable = errors.New("explore: query translation is not available")

type Service struct {
	repo             Repo
	translator       Translator
	cypherTranslator CypherTranslator
	addresses        AddressReader
	// admins reads the identity census admin answers are completed with
	// (UnconfirmedAdmins); nil leaves them Known false.
	admins AdminCensus
}

// NewService builds the engine. Pass WithTranslator to enable NL translation.
func NewService(repo Repo, opts ...Option) *Service {
	s := &Service{repo: repo}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Option configures a Service.
type Option func(*Service)

// WithTranslator enables Translate by wiring an NL→spec translator.
func WithTranslator(t Translator) Option {
	return func(s *Service) { s.translator = t }
}

// WithAdminCensus wires the identity census an admin answer names the
// principals it leaves out from (UnconfirmedAdmins).
func WithAdminCensus(c AdminCensus) Option {
	return func(s *Service) { s.admins = c }
}

// WithCypherTranslator enables NL→Cypher translation via the configured LLM provider.
func WithCypherTranslator(t CypherTranslator) Option {
	return func(s *Service) { s.cypherTranslator = t }
}

// TranslateAndRunCypher converts a natural-language question to Cypher
// via the configured LLM provider, validates it is read-only, then executes it
// against the graph. maxNodes/maxEdges are the caller's caps: <=0 uses the
// defaults (500/2000), anything above the hard caps (2000/5000) is clamped.
//
// A translation failure wraps ErrTranslateFailed (and the provider's own
// error, so a budget refusal stays recognisable); a generated query the guard
// refuses is ErrGeneratedNotReadOnly. Both return the translation so far, so
// the caller can show the query that was refused.
func (s *Service) TranslateAndRunCypher(ctx context.Context, runner CypherRunner, nl string, maxNodes, maxEdges int) (Result, CypherTranslation, error) {
	if s.cypherTranslator == nil || runner == nil {
		return Result{}, CypherTranslation{}, ErrTranslateUnavailable
	}
	tr, err := s.cypherTranslator.TranslateToCypher(ctx, nl)
	if err != nil {
		return Result{}, CypherTranslation{}, fmt.Errorf("TranslateAndRunCypher: %w: %w", ErrTranslateFailed, err)
	}
	// Validate before any execution — LLM output never reaches the graph engine unvalidated.
	if !graphquery.IsReadOnly(tr.Cypher) {
		return Result{}, tr, fmt.Errorf("TranslateAndRunCypher: %w", ErrGeneratedNotReadOnly)
	}
	filterText := CypherFilterText(tr.Cypher)
	tr.UnappliedFilters = UnappliedFilters(nl, filterText)
	tr.ConfirmedOnlyExposure = ConfirmedOnlyExposure(nl, filterText)
	maxNodes, maxEdges = CypherCaps(maxNodes, maxEdges)
	res, err := runner.RunCypher(ctx, tr.Cypher, maxNodes, maxEdges)
	if err != nil {
		return Result{}, tr, fmt.Errorf("TranslateAndRunCypher: execute: %w", err)
	}
	if AsksIAMAdmin(nl, filterText) {
		a := s.UnconfirmedAdmins(ctx)
		tr.AdminUnconfirmed = &a
	}
	return res, tr, nil
}

// Translate turns a natural-language question into a query spec WITHOUT running
// it — the caller reviews/edits, then submits via Run.
func (s *Service) Translate(ctx context.Context, nl string) (GraphQuerySpec, error) {
	if s.translator == nil {
		return GraphQuerySpec{}, ErrTranslateUnavailable
	}
	spec, err := s.translator.Translate(ctx, nl)
	if err != nil {
		return GraphQuerySpec{}, fmt.Errorf("Translate: %w", err)
	}
	return spec, nil
}

// Run compiles and executes a spec as a bounded breadth-first traversal.
func (s *Service) Run(ctx context.Context, spec GraphQuerySpec) (Result, error) {
	if len(spec.Traverse) > maxTraverseSteps {
		return Result{}, fmt.Errorf("Run: %d traverse steps: %w", len(spec.Traverse), ErrTooManySteps)
	}
	maxNodes := clamp(spec.MaxNodes, defaultMaxNodes, hardMaxNodes)
	maxEdges := clamp(spec.MaxEdges, defaultMaxEdges, hardMaxEdges)

	seeds, err := s.repo.MatchSeed(ctx, spec.Seed, maxNodes)
	if err != nil {
		return Result{}, fmt.Errorf("Run: seed: %w", err)
	}
	if len(seeds) == 0 {
		return Result{}, ErrNoSeed
	}

	// A seed list that fills the budget may have left matches out: the engine
	// caps the read at maxNodes and cannot say whether more exist, so a full
	// list is a floor, never the complete count.
	res := Result{Nodes: seeds, Truncated: len(seeds) >= maxNodes}
	seen := make(map[string]bool, len(seeds))
	frontier := make([]string, 0, len(seeds))
	for _, n := range seeds {
		seen[n.ID] = true
		frontier = append(frontier, n.ID)
	}

	for _, step := range spec.Traverse {
		dir := step.Direction
		if dir == "" {
			dir = DirectionOut
		}
		hops := clamp(step.MaxHops, 1, maxHopsPerStep)
		for h := 0; h < hops && len(frontier) > 0; h++ {
			edges, nodes, cut, err := s.repo.Neighbors(ctx, frontier, step.EdgeTypes, dir)
			if err != nil {
				return Result{}, fmt.Errorf("Run: neighbors: %w", err)
			}
			res.Truncated = res.Truncated || cut
			nodeByID := indexNodes(nodes)
			onFrontier := make(map[string]bool, len(frontier))
			for _, id := range frontier {
				onFrontier[id] = true
			}

			var next []string
			for _, e := range edges {
				if len(res.Edges) >= maxEdges {
					res.Truncated = true
					return res, nil
				}
				res.Edges = append(res.Edges, e)

				dstID := farEndpoint(e, dir, onFrontier)
				if seen[dstID] {
					continue
				}
				if len(seen) >= maxNodes {
					res.Truncated = true
					return res, nil
				}
				seen[dstID] = true
				n, ok := nodeByID[dstID]
				if !ok {
					n = Node{ID: dstID} // dangling endpoint
				}
				res.Nodes = append(res.Nodes, n)
				// A sentinel is shown but never expanded: every exposed asset
				// points at the one internet node, so a hop out of it reaches
				// the whole internet-facing estate, not what the seed reaches.
				if !graphschema.IsSentinelNode(n.ID, n.Type) {
					next = append(next, dstID)
				}
			}
			frontier = next
		}
	}
	return res, nil
}

// expandNodeMax caps ExpandNode results so a highly-connected node (e.g. a
// firewall that targets every GCE instance) does not return thousands of
// nodes and crash the graph renderer.
const expandNodeMax = 150

// ExpandNode returns one node's immediate neighborhood (click-to-expand).
func (s *Service) ExpandNode(ctx context.Context, id string, edgeTypes []string, dir Direction) (Result, error) {
	if id == "" {
		return Result{}, ErrInvalidSpec
	}
	if dir == "" {
		dir = DirectionBoth
	}
	edges, nodes, truncated, err := s.repo.Neighbors(ctx, []string{id}, edgeTypes, dir)
	if err != nil {
		return Result{}, fmt.Errorf("ExpandNode: %w", err)
	}
	if len(nodes) > expandNodeMax {
		nodes = nodes[:expandNodeMax]
		truncated = true
	}
	if len(edges) > expandNodeMax {
		edges = edges[:expandNodeMax]
		truncated = true
	}
	return Result{Nodes: nodes, Edges: edges, Truncated: truncated}, nil
}

// farEndpoint returns the node id on the other side of an edge from the frontier.
// Edges arrive in stored orientation (src→dst) whichever way they were walked,
// so for "in" the source is the far end, and for "both" it is whichever end is
// not on the frontier — an inbound edge's far end is its source.
func farEndpoint(e Edge, dir Direction, frontier map[string]bool) string {
	switch dir {
	case DirectionIn:
		return e.SrcID
	case DirectionBoth:
		if frontier[e.DstID] && !frontier[e.SrcID] {
			return e.SrcID
		}
	}
	return e.DstID
}

func indexNodes(nodes []Node) map[string]Node {
	m := make(map[string]Node, len(nodes))
	for _, n := range nodes {
		m[n.ID] = n
	}
	return m
}

// CypherCaps applies the documented Cypher result caps: <=0 is the default,
// anything above the hard cap is clamped to it.
func CypherCaps(maxNodes, maxEdges int) (int, int) {
	return clamp(maxNodes, defaultMaxNodes, hardMaxNodes), clamp(maxEdges, defaultMaxEdges, hardMaxEdges)
}

func clamp(v, def, max int) int {
	if v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}
