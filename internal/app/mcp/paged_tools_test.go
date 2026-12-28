package mcp

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/costdata"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

// pagedCall is one form of a paged tool, called with arguments that page.
type pagedCall struct {
	tool string
	args map[string]any
}

// pagedCalls holds every paged form of every tool that takes a cursor. A new
// paged tool, or a new paged form, adds its call here.
var pagedCalls = []pagedCall{
	{"list_findings", map[string]any{"limit": 1}},
	{"list_decisions", map[string]any{"limit": 1}},
	{"get_decision_execution_audit", map[string]any{"decision_id": "d"}},
	{"search_assets", map[string]any{"query": "web", "limit": 1}},
	{"list_assets", map[string]any{"limit": 1}},
	{"list_notes", map[string]any{"claims": "all", "limit": 1}},
	{"list_note_suggestions", map[string]any{"limit": 1}},
	{"get_compliance", map[string]any{"framework": "cis-aws", "limit": 1}},
	{"get_compliance", map[string]any{"control": "CIS-AWS-4.1", "check_id": "aws-ec2-public-ip", "limit": 1}},
	{"get_review_queue", map[string]any{"limit": 1}},
	{"list_drift_events", map[string]any{"limit": 1}},
	{"list_finding_clusters", map[string]any{"limit": 1}},
	{"get_cost_summary", map[string]any{"limit": 1}},
	{"get_dspm_summary", map[string]any{"lens": "all", "limit": 1}},
}

// pagedToolsHandler registers every paged tool over fakes that return at
// least one row.
func pagedToolsHandler() *Handler {
	notes := newFakeNotes()
	notes.rows, notes.next = []note.Evaluated{sampleClaim()}, "n"
	notes.page = note.SuggestionPage{Items: []note.Suggestion{sampleSuggestion()}, Next: "111"}
	dec := newDecisionFixture(fakeTrail{events: trailEvents(3)}, fakeQueue{items: queueItems()})
	drift := &fakeDrift{read: asset.DriftRead{Events: driftEvents(), Truncated: true, Next: asset.DriftKey{At: time.Now(), AssetID: "a3"}}}
	clusters := fakeClusters{clusters: sampleClusters(), total: 40, gotSource: new(string), log: &reads{}}
	cost := fakeCostStatus{log: &reads{}, savings: costdata.OpportunityReport{Items: []costdata.Opportunity{{AssetID: "vol-1", Type: "ebs_volume"}}}}
	return dec.h.WithDecisionExecution(&fakeExecutionAudit{}).WithNoteReads(notes).WithAssetList(&fakeLister{}).WithDriftEvents(drift).WithFindingClusters(clusters).
		WithCostSummary(cost, &fakeCostAtRisk{log: &reads{}}, cost, cost).
		WithDSPMSummary(fakeRunner{res: explore.Result{Nodes: []explore.Node{{ID: "store-1", Type: "s3_bucket"}}}, log: &reads{}}).
		WithCypherLimit(unlimited{})
}

// Every paged tool's cursor pages a list the result really holds at its top
// level, and a page the response cap shortens does not keep a cursor past the
// rows it cut. A tool naming a field its result does not have (list_assets
// once named "assets" for a result whose rows are "items") kept its cursor
// on every capped page, and each page silently skipped the trimmed rows.
func TestEveryPagedToolPagesARealList(t *testing.T) {
	h := pagedToolsHandler()
	covered := map[string]bool{}
	for _, c := range pagedCalls {
		covered[c.tool] = true
	}
	// Every tool the source declares with a cursor argument, registered or
	// not by this handler, is covered and registered here, so a new paged
	// tool cannot be left out by not wiring it.
	for _, name := range cursorToolsInSource(t) {
		require.Truef(t, covered[name], "%s takes a cursor: add its paged forms to pagedCalls", name)
		tl, ok := h.tools[name]
		require.Truef(t, ok, "%s takes a cursor: register it in pagedToolsHandler", name)
		props, _ := tl.InputSchema["properties"].(map[string]any)
		require.Containsf(t, props, "cursor", "%s", name)
	}
	for name, tl := range h.tools {
		if props, _ := tl.InputSchema["properties"].(map[string]any); props["cursor"] != nil {
			require.Truef(t, covered[name], "%s takes a cursor: add its paged forms to pagedCalls", name)
		}
	}

	for _, c := range pagedCalls {
		t.Run(fmt.Sprintf("%s %v", c.tool, c.args), func(t *testing.T) {
			tl, ok := h.tools[c.tool]
			require.True(t, ok)
			shape := shapeOf(tl, c.args)
			require.NotEmptyf(t, shape.pages, "%s: this form pages, so it names its list", c.tool)

			body := fencedBody(t, callTool(t, adminCtx(), h, c.tool, c.args))
			rows, isList := body[shape.pages].([]any)
			require.Truef(t, isList, "%s pages %q, which the result does not hold as a top-level list (keys: %v)", c.tool, shape.pages, keysOf(body))
			require.NotEmpty(t, rows, "the fake returns a row")

			// The same result with its paged list past the cap and a cursor.
			grown := make([]any, 0, len(rows))
			for size := 0; size < 2*maxResultBytes; {
				for _, r := range rows {
					b, err := json.Marshal(r)
					require.NoError(t, err)
					size += len(b)
					grown = append(grown, r)
				}
			}
			body[shape.pages], body["next_cursor"] = grown, "past-the-page"
			payload, err := json.Marshal(body)
			require.NoError(t, err)

			text, _ := capResult(payload, shape)
			var out map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(text), &out))
			var kept []json.RawMessage
			require.NoError(t, json.Unmarshal(out[shape.pages], &kept))
			require.Less(t, len(kept), len(grown), "the cap shortened the paged list")
			require.NotContains(t, out, "next_cursor", "a cursor kept past the cut would skip the dropped rows")
			var tr truncation
			require.NoError(t, json.Unmarshal(out[truncatedKey], &tr))
			require.True(t, tr.NextCursorDropped)
			require.NotContains(t, tr.HowToPage, "does not page", "the hint for a paged form says how to page")
		})
	}
}

// A result whose cursor names no list it holds cannot say which list the
// cursor pages, so shortening any list drops the cursor: losing a cursor
// costs a re-call, keeping one skips rows silently.
func TestCapResult_CursorOfAnUnnamedListIsDropped(t *testing.T) {
	items := make([]any, 600)
	for i := range items {
		items[i] = map[string]any{"id": fmt.Sprintf("row-%03d", i), "body": string(make([]byte, 300))}
	}
	in, err := json.Marshal(map[string]any{"items": items, "next_cursor": "c"})
	require.NoError(t, err)
	text, _ := capResult(in, shapeWith("assets", "cursor", "limit"))
	var out map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	require.Contains(t, out, truncatedKey)
	require.NotContains(t, out, "next_cursor")
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// cursorToolsInSource names every tool literal in this package's sources
// whose InputSchema has a cursor property.
func cursorToolsInSource(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	var out []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		require.NoError(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if id, isIdent := lit.Type.(*ast.Ident); !isIdent || id.Name != "tool" {
				return true
			}
			name, cursor := "", false
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				switch k, _ := kv.Key.(*ast.Ident); {
				case k != nil && k.Name == "Name":
					if s, ok := kv.Value.(*ast.BasicLit); ok && s.Kind == token.STRING {
						name, _ = strconv.Unquote(s.Value)
					}
				case k != nil && k.Name == "InputSchema":
					ast.Inspect(kv.Value, func(m ast.Node) bool {
						if s, ok := m.(*ast.BasicLit); ok && s.Value == `"cursor"` {
							cursor = true
						}
						return true
					})
				}
			}
			if cursor && name != "" {
				out = append(out, name)
			}
			return true
		})
	}
	require.NotEmpty(t, out, "the scan must see the tools")
	return out
}
