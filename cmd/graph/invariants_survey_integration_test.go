//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/invariants"
	"github.com/vulngraph/vulngraph/internal/invariants/estate"
)

const invariantRepoRoot = "../.."

// survey calls every annRead MCP tool and every documented REST GET with the
// generated argument sets under every caller, and runs K1-K3 over each
// response. A read that fails with a server error is itself a failure.
func (h *harness) survey(t *testing.T, ctx context.Context, label string) {
	t.Helper()
	surfaces, err := invariants.Discover(invariantRepoRoot)
	require.NoError(t, err)
	spec, err := invariants.LoadSpec(invariantRepoRoot)
	require.NoError(t, err)
	subjects := invariants.NewSubjects(h.manifest)
	var ids []string
	for _, s := range h.manifest.Subjects {
		if s.Kind != "decisions" && s.Kind != "aws_org" && !slices.Contains(ids, s.Asset) {
			ids = append(ids, s.Asset)
		}
	}
	listed := map[string]map[string]any{}
	for _, tl := range h.tools(t, ctx, h.callers[invariants.CallerSession]) {
		listed[fmt.Sprint(tl["name"])] = tl
	}
	keypaths := map[string]map[string]string{}
	for _, tool := range surfaces.Tools {
		def, ok := listed[tool.Name]
		if !ok {
			h.report.Fail("E:mcp "+tool.Name, "annRead tool is not in tools/list on this instance")
			continue
		}
		schema, _ := def["inputSchema"].(map[string]any)
		combos := invariants.Combinations(invariants.ParamsFromSchema(schema), ids, knownArgs(tool.Name))
		surface := invariants.SurfaceMCPPrefix + tool.Name
		for _, c := range h.callerOrder() {
			for _, args := range combos {
				doc, err := h.mcp(ctx, c, tool.Name, args)
				var rpc *rpcError
				switch {
				case errors.As(err, &rpc):
					continue // invalid params or out of scope: an answer
				case err != nil:
					h.report.Fail("E:"+surface, fmt.Sprintf("%s %v: %v", c.name, args, err))
					continue
				}
				h.report.Pass("E:" + surface)
				mergeKeyPaths(keypaths, tool.Name, doc)
				h.knownness(c, surface, invariants.Target(args), doc, subjects)
			}
		}
	}
	for _, route := range surfaces.GETs {
		h.surveyRoute(ctx, spec, route, ids, subjects)
	}
	if os.Getenv("INVARIANT_UPDATE_SNAPSHOT") == "1" && label == "sweep2" {
		writeKeyPaths(t, keypaths)
	}
	h.writeRecorded(t, label)
}

// knownArgs are values for arguments no schema can supply: ids of the
// estate's findings, a query, a question.
func knownArgs(tool string) map[string][]any {
	known := map[string][]any{
		"finding_id":  {estate.DecisionFindingID(0)},
		"decision_id": {estate.DecisionAuditID},
		"identifiers": {[]any{estate.BlastHub, estate.PublicRDS}},
		"question":    {"how many EC2 instances are there"},
		"claims":      {"all"},
		"query":       {"acme"},
	}
	if tool == "run_cypher" || tool == "validate_cypher" {
		known["query"] = []any{"MATCH (a:Asset) RETURN count(a) AS n"}
	}
	return known
}

func (h *harness) callerOrder() []caller {
	return []caller{h.callers[invariants.CallerSession], h.callers[invariants.CallerKey], h.callers[invariants.CallerAccountKey]}
}

var (
	pathParam = regexp.MustCompile(`\{([a-z_]+)\}`)
	fieldName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

// surveyRoute reads one GET. A route with a path parameter is read once per
// manifest asset when the parameter is an asset or resource id, and is not
// read otherwise: no subject names a value for it.
func (h *harness) surveyRoute(ctx context.Context, spec invariants.Spec, route string, ids []string, subjects invariants.Subjects) {
	surface := invariants.SurfaceGETPrefix + route
	targets := []string{""}
	if params := pathParam.FindAllStringSubmatch(route, -1); len(params) > 0 {
		if len(params) > 1 || !assetRoute(route) {
			return
		}
		targets = ids
	}
	combos := invariants.Combinations(spec.QueryParamDefs(route), ids, knownArgs(""))
	for _, c := range h.callerOrder() {
		if c.mcpOnly {
			continue
		}
		for _, target := range targets {
			path := pathParam.ReplaceAllString(route, url.PathEscape(target))
			for _, args := range combos {
				q := url.Values{}
				for k, v := range args {
					switch x := v.(type) {
					case []any:
						for _, e := range x {
							q.Add(k, fmt.Sprint(e))
						}
					default:
						q.Set(k, fmt.Sprint(x))
					}
				}
				full := path
				if len(q) > 0 {
					full += "?" + q.Encode()
				}
				code, doc, err := h.get(ctx, c, full)
				switch {
				case err != nil:
					h.report.Fail("E:"+surface, err.Error())
					continue
				case code == http.StatusServiceUnavailable:
					continue // "not measured right now", said as such: an answer
				case code >= 500:
					h.report.Fail("E:"+surface, fmt.Sprintf("%s %s: HTTP %d %v", c.name, full, code, doc))
					continue
				case code != http.StatusOK:
					continue
				}
				h.report.Pass("E:" + surface)
				h.knownness(c, surface, target, doc, subjects)
			}
		}
	}
}

// assetRoute reports whether a route's single path parameter is an asset or
// resource id the manifest can fill.
func assetRoute(route string) bool {
	return strings.HasPrefix(route, "/api/assets/{id}") || strings.HasPrefix(route, "/api/identity/{id}")
}

// knownness runs K1-K3 over one response. A key limited to one account is
// told, honestly, that what spans accounts is not shown to it, so a clean
// twin read through it is not held to K3.
func (h *harness) knownness(c caller, surface, target string, doc any, subjects invariants.Subjects) {
	classes := h.cat.Knownness.Surfaces[surface]
	if len(classes) == 0 {
		return
	}
	violations, evaluated := invariants.CheckKnownness(surface, target, doc, classes, subjects)
	scoped := c.name == invariants.CallerAccountKey
	for _, id := range evaluated {
		if !scoped || !strings.HasPrefix(id, "K3:") {
			h.report.Pass(id)
		}
	}
	for _, v := range violations {
		if scoped && v.Check == "K3" {
			continue
		}
		h.report.Fail(v.ID, fmt.Sprintf("%s at %s: %s", v.Subject, v.Path, v.Detail))
	}
}

// mergeKeyPaths records the JSON paths a tool's response carried, items
// written [*], for the K4 snapshot.
func mergeKeyPaths(into map[string]map[string]string, tool string, doc any) {
	if into[tool] == nil {
		into[tool] = map[string]string{}
	}
	var walk func(v any, at string)
	walk = func(v any, at string) {
		name := at
		if name == "" {
			name = "$"
		}
		switch x := v.(type) {
		case map[string]any:
			if at != "" {
				into[tool][name] = "object"
			}
			for k, child := range x {
				// A key that is data (an asset id, an account number) is a
				// map entry, written * as the OpenAPI paths write one.
				if !fieldName.MatchString(k) {
					k = "*"
				}
				if at == "" {
					walk(child, k)
				} else {
					walk(child, at+"."+k)
				}
			}
		case []any:
			into[tool][name] = "array"
			for _, child := range x {
				walk(child, at+"[*]")
			}
		case float64:
			into[tool][name] = "number"
		case bool:
			into[tool][name] = "boolean"
		case string:
			into[tool][name] = "string"
		}
	}
	walk(doc, "")
}

func writeKeyPaths(t *testing.T, keypaths map[string]map[string]string) {
	t.Helper()
	// Optional keys come and go with the data a run happens to hold, so the
	// snapshot is the union of what runs recorded, not the last run alone.
	path := invariantRepoRoot + "/internal/invariants/testdata/mcp_keypaths.json"
	var prior map[string][]invariants.ValuePath
	if raw, err := os.ReadFile(path); err == nil {
		require.NoError(t, json.Unmarshal(raw, &prior))
	}
	for tool, paths := range prior {
		if keypaths[tool] == nil {
			keypaths[tool] = map[string]string{}
		}
		for _, p := range paths {
			if _, ok := keypaths[tool][p.Path]; !ok {
				keypaths[tool][p.Path] = p.Type
			}
		}
	}
	out := map[string][]invariants.ValuePath{}
	for tool, paths := range keypaths {
		for p, typ := range paths {
			out[tool] = append(out[tool], invariants.ValuePath{Path: p, Type: typ})
		}
		sort.Slice(out[tool], func(i, j int) bool { return out[tool][i].Path < out[tool][j].Path })
	}
	b, err := json.MarshalIndent(out, "", " ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, append(b, '\n'), 0o644))
}

// writeRecorded saves the session's REST responses for the frontend checks.
func (h *harness) writeRecorded(t *testing.T, label string) {
	t.Helper()
	b, err := json.Marshal(h.recorded)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(h.outDir+"/rest-responses-"+label+".json", b, 0o644))
	b, err = json.Marshal(h.recordedMCP)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(h.outDir+"/mcp-responses-"+label+".json", b, 0o644))
	h.recorded, h.recordedMCP = map[string]any{}, map[string]any{}
}
