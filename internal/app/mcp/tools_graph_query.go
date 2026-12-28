package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// graph_query translation paths.
const (
	// pathSpec: the question became a traversal spec, run as a bounded BFS.
	pathSpec = "bfs_spec"
	// pathCypher: the spec translation found no seed, so the question went to
	// the NL→Cypher translator.
	pathCypher = "nl_cypher"
	// pathBlast: a blast-radius question about one asset, answered by the
	// blast-radius walk get_asset_context runs.
	pathBlast = "blast_walk"
)

// blastQuestion is a question about an asset's blast radius.
var blastQuestion = regexp.MustCompile(`(?i)\bblast[\s_-]*radius\b`)

// graphQueryResponse is a graph_query answer with what was run to produce it:
// a translated question can answer a different one, and the caller can only
// tell from the query itself.
type graphQueryResponse struct {
	explore.Result
	TranslationPath string                  `json:"translation_path"`
	Spec            *explore.GraphQuerySpec `json:"spec,omitempty"`
	Cypher          string                  `json:"cypher,omitempty"`
	// SpecSkipped says why the spec path did not answer, on the Cypher path.
	SpecSkipped string `json:"spec_skipped,omitempty"`
	// Blast is the blast_radius_* summary get_asset_context gives the seed, on
	// the blast_walk path.
	Blast map[string]any `json:"blast,omitempty"`
	// Warnings name the question's filters the query does not mention.
	Warnings []string `json:"warnings,omitempty"`
}

// confirmedOnlyWarning is the warning for an exposure question whose query
// filters on the exposed flag: it keeps the confirmed tier and drops every
// possible-tier asset.
const confirmedOnlyWarning = "the question asks about internet exposure but the query filters on exposed, which is 1 only for CONFIRMED exposure: " +
	"possible-tier assets (load balancers, ECS services and API gateways until a path evaluator proves them) are left out; " +
	"match the ExposedToInternet edge to the internet node for every tier, with run_cypher"

// filterWarnings names each filter the question states that query does not
// apply. query is the filtering part of the Cypher (explore.CypherFilterText)
// or the spec's JSON, whose traversal edge types are its only filter.
func filterWarnings(question, query string) []string {
	var out []string
	for _, f := range explore.UnappliedFilters(question, query) {
		w := fmt.Sprintf("the question asks about %s but the query does not filter on it: the result may answer a broader question; check spec or cypher, or ask with run_cypher", f.Name)
		if f.Hint != "" {
			w += "; " + f.Hint
		}
		out = append(out, w)
	}
	if explore.ConfirmedOnlyExposure(question, query) {
		out = append(out, confirmedOnlyWarning)
	}
	return out
}

// specWarnings is filterWarnings for a spec: a spec only seeds by id, type
// and provider and every seed it matches is returned, so a property filter
// can only appear as a traversal and is never applied to the seeds.
func specWarnings(question string, spec explore.GraphQuerySpec) []string {
	raw, err := json.Marshal(spec)
	if err != nil {
		return []string{"the spec could not be read back; check it before relying on the result"}
	}
	w := filterWarnings(question, string(raw))
	if len(w) == 0 && len(filterWarnings(question, "")) > 0 {
		w = append(w, "a spec returns every seed it matched, whether or not its traversal reached anything: it cannot filter by exposure, KEV or encryption; use run_cypher for that")
	}
	return w
}

// relationshipSpec is a spec that seeds by type or provider and traverses: a
// relationship question ("which roles can escalate to another role"). Run
// returns every seed it matched whether or not it takes part, so it listed
// every role in the estate beside three escalation edges.
func relationshipSpec(spec explore.GraphQuerySpec) bool {
	return len(spec.Seed.IDs) == 0 && len(spec.Traverse) > 0
}

const relationshipSkipped = "the traversal spec seeds by type, and a type seed returns every asset of the type, not only those in the relationship: answered as Cypher instead"

// specPathWarnings are the warnings of an answer from the spec path.
func specPathWarnings(question string, spec explore.GraphQuerySpec) []string {
	w := specWarnings(question, spec)
	if relationshipSpec(spec) {
		w = append(w, "the spec seeds by type, so it returns every asset of the type, whether or not it takes part in the relationship; "+
			"a seed with no edge in the result does not take part, and run_cypher answers with only those that do")
	}
	if blastQuestion.MatchString(question) {
		w = append(w, "a spec's traversal is not the blast-radius walk (attack direction, the walked relationships, the seed's depth): "+
			"get_asset_context gives one asset's blast radius")
	}
	return w
}

// blastAnswer answers a blast-radius question about one asset with the walk
// get_asset_context runs, so the two tools give the same radius. A spec
// traversal cannot: it follows one direction for every edge type, any edge
// type when none is named, and the internet node into every exposed asset.
func (h *Handler) blastAnswer(ctx context.Context, spec explore.GraphQuerySpec) graphQueryResponse {
	id := spec.Seed.IDs[0]
	blast := map[string]any{}
	resp := graphQueryResponse{TranslationPath: pathBlast, Spec: &spec, Blast: blast}
	br, measured := h.blastSection(ctx, id, blast)
	if !measured {
		resp.Warnings = []string{"the blast radius of " + id + " was not measured (blast.blast_radius_reason): no node list is an unknown radius, not an empty one"}
		return resp
	}
	for _, a := range br.Assets {
		resp.Nodes = append(resp.Nodes, explore.Node{
			ID: a.ID, Type: a.Type, Name: a.Name, Provider: string(a.Provider), Region: a.Region, AccountID: a.AccountID, Score: int(a.RiskScore),
		})
	}
	for _, e := range br.Edges {
		resp.Edges = append(resp.Edges, explore.Edge{SrcID: e.SrcID, DstID: e.DstID, EdgeType: e.EdgeType})
	}
	resp.Truncated = br.Truncated
	return resp
}

const graphQueryDescription = "Answer a natural-language question about the asset graph: translates it to a query and runs it, returning matching assets + relationships. " +
	"Every result says what ran: translation_path bfs_spec (a traversal spec, in spec: it seeds by id, type and provider only and returns every seed it matched, up to max_nodes, with truncated true when the seeds fill it; " +
	"a traversal never expands through the internet node or another sentinel), " +
	"blast_walk (a blast-radius question about one asset: the walk get_asset_context runs, with its blast_radius_* summary in blast) " +
	"or nl_cypher (model-written Cypher, in cypher; spec_skipped says why the spec path did not answer, e.g. a relationship question seeded by type). " +
	"warnings name a filter the question states (internet exposure, world-open ingress, KEV, encryption, admin) that the query does not apply, or an exposure filter kept to the confirmed tier: " +
	"the result then answers a different question. Internet exposure means every tier; exposed = 1 is confirmed only. " +
	"On an admin question about AWS roles and users, a warning counts, with get_identity_summary's numbers and reasons, the principals whose admin is unconfirmed (scps_unread, grant_unresolved) or not established (not_evaluated, policies_unread): never admin, and not in the answer. " +
	"The graph holds only the assets its load rule keeps: when the answer is about an asset type of which the graph holds fewer than the inventory, a warning says how many, so a count or list is not read as the estate's. " +
	"Check spec or cypher before relying on the answer; run_cypher runs a query you wrote."

func (h *Handler) registerGraphQuery(graph GraphExplorer, cypher GraphCypher) {
	h.register(tool{
		Name:        "graph_query",
		Annotations: annRead,
		Description: graphQueryDescription,
		InputSchema: objSchema(map[string]any{"question": strProp("the natural-language question")}, "question"),
		limit:       limitLLM,
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			q, _ := args["question"].(string)
			if strings.TrimSpace(q) == "" {
				return nil, fmt.Errorf("graph_query: %w: question is required", errInvalidParams)
			}
			// Try structured BFS traversal first (fast, precise).
			skipped := "the question could not be translated to a traversal spec"
			spec, err := graph.Translate(ctx, q)
			switch {
			case err != nil:
			case blastQuestion.MatchString(q) && len(spec.Seed.IDs) == 1:
				return h.blastAnswer(ctx, spec), nil
			case relationshipSpec(spec) && cypher != nil:
				skipped = relationshipSkipped
			default:
				result, runErr := graph.Run(ctx, spec)
				if runErr == nil {
					warnings := append(specPathWarnings(q, spec), h.prunedCoverage(ctx, cypher, explore.TypeFilter{Types: spec.Seed.Types, Asked: explore.QuestionTypes(q), Mentioned: explore.QuestionMentions(q), Structured: true})...)
					return graphQueryResponse{Result: result, TranslationPath: pathSpec, Spec: &spec, Warnings: warnings}, nil
				}
				if !errors.Is(runErr, explore.ErrNoSeed) {
					return nil, fmt.Errorf("graph_query: %w", runErr)
				}
				skipped = "the traversal spec matched no seed asset"
			}
			// Fallback: NL → Cypher via the configured LLM provider (handles open-ended questions,
			// multi-hop patterns, and queries that don't fit the BFS seed model).
			if cypher == nil {
				return nil, errors.New("graph_query: graph engine not available")
			}
			result, tr, nlErr := graph.TranslateAndRunCypher(ctx, cypher, q, 0, 0)
			if errors.Is(nlErr, explore.ErrTranslateUnavailable) {
				return nil, errGraphQueryUnavailable
			}
			if nlErr != nil {
				return nil, fmt.Errorf("graph_query: %w", nlErr)
			}
			warnings := filterWarnings(q, explore.CypherFilterText(tr.Cypher))
			if a := tr.AdminUnconfirmed; a != nil && a.Note() != "" {
				warnings = append(warnings, a.Note())
			}
			// The question's own type names are compared too, so a query that
			// answers with another type (rds_instance for "rds clusters") says
			// so, as the Explore page's Ask AI does.
			warnings = append(warnings, h.prunedCoverage(ctx, cypher, explore.NLCoverage(q, tr.Cypher))...)
			return graphQueryResponse{
				Result: result, TranslationPath: pathCypher, Cypher: tr.Cypher, SpecSkipped: skipped,
				Warnings: warnings,
			}, nil
		},
	})
}
