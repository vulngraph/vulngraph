package mcp

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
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
	{"search_assets", map[string]any{"query": "web", "limit": 1}},
	{"list_assets", map[string]any{"limit": 1}},
	{"list_notes", map[string]any{"claims": "all", "limit": 1}},
	{"list_note_suggestions", map[string]any{"limit": 1}},
	{"get_compliance", map[string]any{"framework": "cis-aws", "limit": 1}},
	{"get_compliance", map[string]any{"control": "CIS-AWS-4.1", "check_id": "aws-ec2-public-ip", "limit": 1}},
	{"get_review_queue", map[string]any{"limit": 1}},
	{"list_drift_events", map[string]any{"limit": 1}},
	{"list_finding_clusters", map[string]any{"limit": 1}},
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
	return dec.h.WithNoteReads(notes).WithAssetList(&fakeLister{}).WithDriftEvents(drift).WithFindingClusters(clusters)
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
	for name, tl := range h.tools {
		if tl.pages != "" || tl.pagesFor != nil {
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
