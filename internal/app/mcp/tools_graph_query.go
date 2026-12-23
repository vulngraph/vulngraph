package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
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
)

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
	// Warnings name the question's filters the query does not mention.
	Warnings []string `json:"warnings,omitempty"`
}

// queryFilter is a condition a question can state, and the identifiers of
// the query language that apply it: Asset properties and rel tables from the
// graphschema registry, or a quoted literal. terms match whole words in the
// question; evidence matches whole identifiers in the query, so exposed_secret
// is not exposed and internet_gateway is not 'internet'.
type queryFilter struct {
	name     string
	terms    *regexp.Regexp
	evidence []string
}

// Phrases that name a thing rather than state a filter: an exposed secret is a
// credential node, an internet gateway a resource type.
var nonFilterPhrases = regexp.MustCompile(`(?i)\bexposed[ _-]secrets?\b|\binternet[ _-]gateways?\b`)

var queryFilters = []queryFilter{
	{"internet exposure",
		regexp.MustCompile(`(?i)\b(exposed|exposure|internet[ -]facing|public[ -]facing|publicly accessible|(from|to|on) the internet)\b`),
		[]string{"exposed", "public", "ExposedToInternet", "ExposedToInternetK8sWorkload", "'internet'"}},
	{"known exploited (KEV)",
		regexp.MustCompile(`(?i)\b(kev|known[ -]exploited|actively exploited)\b`),
		[]string{"has_kev"}},
	{"encryption",
		regexp.MustCompile(`(?i)\b(encrypted|unencrypted|encryption|not encrypted)\b`),
		[]string{"encrypted"}},
}

// queryToken is one identifier or quoted literal of a query or spec.
var queryToken = regexp.MustCompile(`'[^']*'|"[^"]*"|[A-Za-z_][A-Za-z0-9_]*`)

// queryTokens is the set of whole identifiers and literals in query. A JSON
// string ("ExposedToInternet" in a spec) counts as the identifier it holds.
func queryTokens(query string) map[string]bool {
	out := map[string]bool{}
	for _, t := range queryToken.FindAllString(query, -1) {
		if strings.HasPrefix(t, `"`) {
			t = strings.Trim(t, `"`)
		}
		out[t] = true
	}
	return out
}

// filterWarnings names each filter the question states that query does not
// apply. query is the Cypher text or the spec's JSON.
func filterWarnings(question, query string) []string {
	q := nonFilterPhrases.ReplaceAllString(question, " ")
	tokens := queryTokens(query)
	var out []string
	for _, f := range queryFilters {
		if !f.terms.MatchString(q) || slices.ContainsFunc(f.evidence, func(e string) bool { return tokens[e] }) {
			continue
		}
		out = append(out, fmt.Sprintf("the question asks about %s but the query does not filter on it: the result may answer a broader question; check spec or cypher, or ask with run_cypher", f.name))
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

const graphQueryDescription = "Answer a natural-language question about the asset graph: translates it to a query and runs it, returning matching assets + relationships. " +
	"Every result says what ran: translation_path bfs_spec (a traversal spec, in spec: it seeds by id, type and provider only and returns every seed it matched) " +
	"or nl_cypher (model-written Cypher, in cypher; spec_skipped says why the spec path did not answer). " +
	"warnings name a filter the question states (internet exposure, KEV, encryption) that the query does not apply: the result then answers a broader question. " +
	"Check spec or cypher before relying on the answer; run_cypher runs a query you wrote."

func (h *Handler) registerGraphQuery(graph GraphExplorer, cypher GraphCypher) {
	h.register(tool{
		Name:        "graph_query",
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
			if err == nil {
				result, runErr := graph.Run(ctx, spec)
				if runErr == nil {
					return graphQueryResponse{Result: result, TranslationPath: pathSpec, Spec: &spec, Warnings: specWarnings(q, spec)}, nil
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
			result, query, nlErr := graph.TranslateAndRunCypher(ctx, cypher, q, 0, 0)
			if errors.Is(nlErr, explore.ErrTranslateUnavailable) {
				return nil, errGraphQueryUnavailable
			}
			if nlErr != nil {
				return nil, fmt.Errorf("graph_query: %w", nlErr)
			}
			return graphQueryResponse{
				Result: result, TranslationPath: pathCypher, Cypher: query, SpecSkipped: skipped,
				Warnings: filterWarnings(q, query),
			}, nil
		},
	})
}
