package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

const (
	toolGetGraphSchema   = "get_graph_schema"
	toolListGraphExample = "list_graph_examples"

	resourceSchemaDigest = "vulngraph://graph/schema"
	resourceSchemaJSON   = "vulngraph://graph/schema.json"
	resourceExamples     = "vulngraph://graph/examples"
)

// WithGraphExamples sets the worked examples list_graph_examples and the
// examples resource serve; the catalogue alone by default (serve adds the
// named queries).
func (h *Handler) WithGraphExamples(ex []graphschema.Example) *Handler {
	h.examples = ex
	return h
}

// graphExample is one worked example on the wire.
type graphExample struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Category    string   `json:"category"`
	Cypher      string   `json:"cypher"`
	Params      []string `json:"params,omitempty"`
	// RequiresConnector names the connector type the query reads; without one
	// it returns nothing by construction.
	RequiresConnector string `json:"requires_connector,omitempty"`
	Source            string `json:"source"`
}

// registerSchemaTools adds get_graph_schema and list_graph_examples. They are
// two tools because they answer two questions: the schema is one bounded
// document an agent reads once, the examples are a long list it searches.
func (h *Handler) registerSchemaTools() {
	h.register(tool{
		Name:        toolGetGraphSchema,
		Annotations: annRead,
		Description: "Read the graph schema before writing Cypher: the query rules, every queryable node label with its " +
			"properties (type, meaning, values), the traversable relationships with their (FROM)->(TO) direction, and " +
			"worked examples. Pass label for one label in full, with every relationship that touches it. " +
			"format=json returns the full machine-readable schema instead of the text digest.",
		InputSchema: objSchema(map[string]any{
			"label":  strProp("optional node label, e.g. IamRole, for its properties and relationships"),
			"format": map[string]any{"type": "string", "enum": []string{"digest", "json"}, "description": "digest (default, text) or json"},
		}),
		handler: func(_ context.Context, args map[string]any) (any, error) {
			label, _ := args["label"].(string)
			format, _ := args["format"].(string)
			if format != "" && format != "digest" && format != "json" {
				return nil, fmt.Errorf("%w: format must be digest or json", errInvalidParams)
			}
			return graphSchemaResult(label, format)
		},
	})
	h.register(tool{
		Name:        toolListGraphExample,
		Annotations: annRead,
		Description: "List worked Cypher examples to adapt or run: the console's catalogue and the named investigation queries, " +
			"each with id, title, description, category, the query and params (the $names it takes). Filter by category or by text: " +
			"every word of text must appear in the id, title, description or query (\"admin escalate\", \"attack path\", \"secret workload\"). " +
			"Run one as it is with run_cypher example_id, passing params with a value for each it lists. " +
			"A blast radius is not an example: get_asset_context (with direction) and investigate_resource walk it from a seed of any label. " +
			"Examples are validated against the schema; whether one returns rows depends on your data.",
		InputSchema: objSchema(map[string]any{
			"category": strProp("optional category, e.g. \"IAM / Privilege escalation\" or \"Named queries\""),
			"text":     strProp("optional words to match, case-insensitive; an example matches when it holds every word"),
		}),
		handler: func(_ context.Context, args map[string]any) (any, error) {
			category, _ := args["category"].(string)
			text, _ := args["text"].(string)
			out := h.filterExamples(category, text)
			return map[string]any{"examples": out, "count": len(out)}, nil
		},
	})
}

func graphSchemaResult(label, format string) (any, error) {
	if label == "" {
		if format == "json" {
			return rawSchema()
		}
		return map[string]any{"schema": graphschema.Digest(), "load_rule": graphschema.LoadRule()}, nil
	}
	n, ok := labelByName(label)
	if !ok {
		names := make([]string, 0, len(graphschema.NodeLabels))
		for _, l := range graphschema.NodeLabels {
			names = append(names, l.Name)
		}
		return nil, fmt.Errorf("%w: unknown label %q; labels: %s", errInvalidParams, label, strings.Join(names, ", "))
	}
	if format == "json" {
		var rels []graphschema.Rel
		for _, r := range graphschema.Rels {
			if r.From == n.Name || r.To == n.Name {
				rels = append(rels, r)
			}
		}
		return map[string]any{"label": labelJSON(n), "rels": relsJSON(rels)}, nil
	}
	d, _ := graphschema.LabelDigest(n.Name)
	return map[string]any{"schema": d}, nil
}

func labelByName(name string) (graphschema.NodeLabel, bool) {
	for _, n := range graphschema.NodeLabels {
		if strings.EqualFold(n.Name, name) {
			return n, true
		}
	}
	return graphschema.NodeLabel{}, false
}

type propJSON struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	Doc    string   `json:"doc"`
	Values []string `json:"values,omitempty"`
}

func propsJSON(props []graphschema.Prop) []propJSON {
	out := make([]propJSON, 0, len(props))
	for _, p := range props {
		out = append(out, propJSON{p.Name, string(p.Type), p.Doc, p.Values})
	}
	return out
}

func labelJSON(n graphschema.NodeLabel) map[string]any {
	return map[string]any{"name": n.Name, "cypher": graphschema.CypherLabel(n.Name), "doc": n.Doc, "props": propsJSON(n.Props)}
}

func relsJSON(rels []graphschema.Rel) []map[string]any {
	out := make([]map[string]any, 0, len(rels))
	for _, r := range rels {
		m := map[string]any{"name": r.Name, "from": r.From, "to": r.To, "loaded": r.Loaded, "doc": r.Doc, "props": propsJSON(r.Props)}
		if r.DropReason != "" {
			m["drop_reason"] = r.DropReason
		}
		out = append(out, m)
	}
	return out
}

// rawSchema is the registry export, as a JSON value rather than a string.
func rawSchema() (json.RawMessage, error) {
	b, err := graphschema.ExportJSON()
	if err != nil {
		return nil, fmt.Errorf("rawSchema: %w", err)
	}
	return b, nil
}

func (h *Handler) graphExamples() []graphschema.Example {
	if h.examples == nil {
		return graphschema.CypherExamples()
	}
	return h.examples
}

// filterExamples returns the examples of category (any when empty) whose id,
// title, description or query holds every word of text, so "attack path rds"
// finds an example that says "attack path" and "rds" apart.
func (h *Handler) filterExamples(category, text string) []graphExample {
	words := strings.Fields(strings.ToLower(text))
	out := []graphExample{}
	for _, ex := range h.graphExamples() {
		if category != "" && !strings.EqualFold(ex.Category, category) {
			continue
		}
		hay := strings.ToLower(ex.ID + "\n" + ex.Title + "\n" + ex.Description + "\n" + ex.Cypher)
		if !containsAll(hay, words) {
			continue
		}
		out = append(out, graphExample(ex))
	}
	return out
}

func containsAll(hay string, words []string) bool {
	for _, w := range words {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

// exampleByID is the worked example run_cypher's example_id names.
func (h *Handler) exampleByID(id string) (graphschema.Example, bool) {
	for _, ex := range h.graphExamples() {
		if ex.ID == id {
			return ex, true
		}
	}
	return graphschema.Example{}, false
}

// resources are the MCP resources every endpoint serves. Each is static per
// build and carries no estate data, so no result fence is needed.
var resources = []map[string]any{
	{"uri": resourceSchemaDigest, "name": "Graph schema digest", "mimeType": "text/markdown",
		"description": "Query rules, queryable labels and properties, traversable relationships and worked examples."},
	{"uri": resourceSchemaJSON, "name": "Graph schema (JSON)", "mimeType": "application/json",
		"description": "Every node label, property, relationship and edge type, machine-readable."},
	{"uri": resourceExamples, "name": "Worked Cypher examples", "mimeType": "application/json",
		"description": "The example catalogue and the named investigation queries."},
}

// groundRulesEntry lists the declared ground rules, which are estate data and so
// served only when a knowledge source is configured.
var groundRulesEntry = map[string]any{
	"uri": resourceGroundRules, "name": "Declared ground rules", "mimeType": "text/plain",
	"description": "The ground rules, runbooks, trackers and escalations a person declared for the estate and for the caller's accounts, with how far to rely on each. Read it before answering who owns something or who to escalate to.",
}

// knowledgeResourceOpen reports whether the caller may read the ground-rules
// resource: a knowledge source is configured and the credential may call
// search_knowledge, so a tool limit or an account limit that closes the tool
// closes the resource too. The schema and examples resources hold no estate data
// and stay open to every credential but an inventory-only key.
func (h *Handler) knowledgeResourceOpen(ctx context.Context) bool {
	return h.knowledge != nil && toolRefusal(ctx, toolSearchKnowledge) == ""
}

// resourceList is the resources this caller may read.
func (h *Handler) resourceList(ctx context.Context) []map[string]any {
	if !h.knowledgeResourceOpen(ctx) {
		return resources
	}
	return append(slices.Clone(resources), groundRulesEntry)
}

// readResource answers resources/read for one URI.
func (h *Handler) readResource(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.URI == "" {
		return nil, &rpcError{Code: codeInvalidParams, Message: "invalid params: uri is required"}
	}
	var mime, text string
	switch p.URI {
	case resourceSchemaDigest:
		mime, text = "text/markdown", graphschema.Digest()
	case resourceSchemaJSON:
		b, err := graphschema.ExportJSON()
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: "schema export failed"}
		}
		mime, text = "application/json", string(b)
	case resourceExamples:
		b, err := json.Marshal(map[string]any{"examples": h.filterExamples("", "")})
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: "examples export failed"}
		}
		mime, text = "application/json", string(b)
	case resourceGroundRules:
		if !h.knowledgeResourceOpen(ctx) {
			return nil, &rpcError{Code: codeResourceNotFound, Message: "unknown resource: " + p.URI}
		}
		doc, rerr := h.groundRulesResource(ctx)
		if rerr != nil {
			return nil, rerr
		}
		mime, text = "text/plain", doc
	default:
		return nil, &rpcError{Code: codeResourceNotFound, Message: "unknown resource: " + p.URI}
	}
	return map[string]any{"contents": []map[string]any{{"uri": p.URI, "mimeType": mime, "text": text}}}, nil
}
