package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/govern"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type fakeExecutionAudit struct {
	cursor string
}

func (f *fakeExecutionAudit) PlanDecisionPage(_ context.Context, _, cursor string) (executor.DecisionPlan, error) {
	f.cursor = cursor
	return executor.DecisionPlan{AuditKnown: true, AuditTruncated: true, AuditNextCursor: "next", Audit: []executor.AuditEvent{{Actor: "user"}}}, nil
}

func TestDecisionExecutionAudit_AdminAndCursor(t *testing.T) {
	r := &fakeExecutionAudit{}
	h := newHandler().WithDecisionExecution(r)
	call := toolCall(t, "get_decision_execution_audit", map[string]any{"decision_id": "d", "cursor": "previous"})
	got := fencedBody(t, rpcCtx(t, adminCtx(), h, call))
	require.Equal(t, true, got["audit_known"])
	require.Equal(t, true, got["audit_truncated"])
	require.Equal(t, "next", got["next_cursor"])
	require.Equal(t, "previous", r.cursor)
	require.NotNil(t, rpcCtx(t, viewerCtx(), h, call).Error)
	scope, ok := estatescope.New([]string{"111"})
	require.True(t, ok)
	require.NotNil(t, rpcCtx(t, estatescope.With(adminCtx(), scope), h, call).Error)
}

// fakeTrail is the decision trail behind the real respond.Handler, so MCP and
// REST are driven by one source.
type fakeTrail struct {
	events    []respond.AuditEvent
	summary   respond.DecisionsSummary
	hotspots  []respond.EscalationHotspot
	err       error
	log       *reads
	gotLim    *int
	gotFilter *respond.DecisionFilter
}

func (f fakeTrail) ListDecisions(_ context.Context, _ time.Time, _ string, limit int, filter respond.DecisionFilter) ([]respond.AuditEvent, error) {
	f.log.add("ListDecisions")
	*f.gotLim = limit
	if f.gotFilter != nil {
		*f.gotFilter = filter
	}
	return f.events, f.err
}

// detailsAsObjects is a REST decisions page as list_decisions returns it:
// each details string parsed into the object it holds.
func detailsAsObjects(t *testing.T, page any) any {
	t.Helper()
	for _, it := range page.(map[string]any)["items"].([]any) {
		row := it.(map[string]any)
		if s, ok := row["details"].(string); ok {
			var v any
			require.NoError(t, json.Unmarshal([]byte(s), &v))
			row["details"] = v
		}
	}
	return page
}

func (f fakeTrail) DecisionsSummary(context.Context) (respond.DecisionsSummary, error) {
	f.log.add("DecisionsSummary")
	return f.summary, f.err
}

func (f fakeTrail) EscalationHotspots(context.Context) ([]respond.EscalationHotspot, error) {
	f.log.add("EscalationHotspots")
	return f.hotspots, f.err
}

type trailFindings struct{}

func (trailFindings) ByIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	out := make([]finding.Finding, 0, len(ids))
	for _, id := range ids {
		out = append(out, finding.Finding{ID: id, Title: "Public bucket", ResourceID: "bucket-1"})
	}
	return out, nil
}

type fakeQueue struct {
	items    []govern.QueueItem
	err      error
	gotClass *string
	log      *reads
	// pending is the decisions pending beyond those read; 0 is a complete scan.
	pending int
	gotScan *string
}

func (f fakeQueue) QueueFrom(_ context.Context, class, scanCursor string) (govern.Queue, error) {
	f.log.add("Queue")
	*f.gotClass = class
	if f.gotScan != nil {
		*f.gotScan = scanCursor
	}
	q := govern.Queue{Items: f.items, DecisionsTotal: len(f.items) + f.pending, DecisionsRead: len(f.items)}
	if f.pending > 0 {
		q.NextScanCursor = "next-scan"
	}
	return q, f.err
}

type decisionFixture struct {
	h      *Handler
	rest   *respond.Handler
	log    *reads
	gotLim *int
	class  *string
}

func newDecisionFixture(trail fakeTrail, queue fakeQueue) decisionFixture {
	log := &reads{}
	lim := 0
	class := ""
	trail.log, trail.gotLim = log, &lim
	queue.log, queue.gotClass = log, &class
	rest := respond.NewHandler(trail, trailFindings{})
	return decisionFixture{h: newHandler().WithDecisions(rest, queue), rest: rest, log: log, gotLim: &lim, class: &class}
}

func trailEvents(n int) []respond.AuditEvent {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	out := make([]respond.AuditEvent, n)
	for i := range out {
		out[i] = respond.AuditEvent{
			ID: "d" + string(rune('a'+i)), TS: base.Add(-time.Duration(i) * time.Minute), Actor: "agent", Action: "decision",
			TargetType: "finding", TargetID: "f" + string(rune('a'+i)), Details: `{"action_class":"observe"}`,
		}
	}
	return out
}

func queueItems() []govern.QueueItem {
	return []govern.QueueItem{
		{ClusterKey: "aws_open_sg|sg_rule_remove", Title: "Open security group", ActionClass: "sg_rule_remove", Outcome: "parked_for_approval",
			WorstScore: 90, BlastRadius: 12, BlastRadiusKnown: false, Count: 3, Resources: 2, FindingIDs: []string{"f1", "f2", "f3"}},
		{ClusterKey: "aws_key|iam_key_disable", Title: "Old key", ActionClass: "iam_key_disable", Outcome: "escalated", WorstScore: 60},
	}
}

func TestListDecisions_MatchesREST(t *testing.T) {
	fx := newDecisionFixture(fakeTrail{events: trailEvents(2)}, fakeQueue{})

	got := fencedBody(t, callTool(t, viewerCtx(), fx.h, "list_decisions", map[string]any{"limit": respond.DecisionsPageLimit, "include_details": true}))
	rest := restBody(t, fx.rest.ListDecisions, "/api/decisions")
	require.Equal(t, detailsAsObjects(t, rest), any(got), "the REST page, with details an object rather than a JSON string")
	require.Len(t, got["items"], 2)
	require.Equal(t, "Public bucket", got["items"].([]any)[0].(map[string]any)["target_title"], "targets are resolved to findings")
	require.Equal(t, respond.DecisionsPageLimit, *fx.gotLim)
}

// With no arguments the page is smaller than REST's and leaves out the raw
// details, so it fits under the response cap; include_details brings them back.
func TestListDecisions_DefaultPageIsLean(t *testing.T) {
	fx := newDecisionFixture(fakeTrail{events: trailEvents(2)}, fakeQueue{})

	requireRPCError(t, callTool(t, viewerCtx(), fx.h, "list_decisions", map[string]any{"limit": 0}), codeInvalidParams)
	got := fencedBody(t, callTool(t, viewerCtx(), fx.h, "list_decisions", nil))
	require.Equal(t, defaultDecisionsLimit, *fx.gotLim)
	for _, it := range got["items"].([]any) {
		require.NotContains(t, it, "details")
		require.Contains(t, it, "confidence_reason")
	}
	full := fencedBody(t, callTool(t, viewerCtx(), fx.h, "list_decisions", map[string]any{"include_details": true}))
	require.Equal(t, map[string]any{"action_class": "observe"}, full["items"].([]any)[0].(map[string]any)["details"], "details is an object, not a JSON string")
}

// remediatedFindings resolves every target to a finding with realistic text.
type remediatedFindings struct{}

func (remediatedFindings) ByIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	out := make([]finding.Finding, 0, len(ids))
	for _, id := range ids {
		out = append(out, finding.Finding{
			ID: id, Title: strings.Repeat("S3 bucket allows public read access through its bucket policy ", 2),
			ResourceID:    "arn:aws:s3:::" + strings.Repeat("acme-prod-data-", 4) + id,
			MustFixReason: "internet-reachable (2 hops) · KEV · blast 42",
			Remediation:   strings.Repeat("Remove the public principal from the bucket policy and enable Block Public Access. ", 12),
		})
	}
	return out, nil
}

// A full default page of realistically sized decisions fits under the cap
// whole, with no truncation, and so does one with its details.
func TestListDecisions_DefaultPageFitsTheCap(t *testing.T) {
	details := `{"action_class":"modify","outcome":"escalated","confidence_band":"insufficient","sample_count":0,` +
		`"summary":"` + strings.Repeat("restrict the bucket policy ", 8) + `","rationale":"` + strings.Repeat("the bucket is public and holds data; ", 40) +
		`","cove_concerns":["` + strings.Repeat("the policy may serve a website ", 6) + `"],"escalation_reason":"insufficient_confidence"}`
	events := make([]respond.AuditEvent, respond.DecisionsPageLimit)
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	for i := range events {
		events[i] = respond.AuditEvent{
			ID: fmt.Sprintf("decision-%04d-%s", i, strings.Repeat("x", 24)), TS: base.Add(-time.Duration(i) * time.Minute),
			Actor: "agent", Action: "decision", TargetType: "finding", TargetID: fmt.Sprintf("finding-%04d-%s", i, strings.Repeat("y", 40)),
			Details: details,
		}
	}
	lim := 0
	trail := clampedTrail{events: events, log: &reads{}, gotLim: &lim}
	h := newHandler().WithDecisions(respond.NewHandler(trail, remediatedFindings{}), fakeQueue{log: &reads{}, gotClass: new(string)})
	for name, args := range map[string]map[string]any{
		"default":              nil,
		"default with details": {"include_details": true},
	} {
		t.Run(name, func(t *testing.T) {
			resp := callTool(t, viewerCtx(), h, "list_decisions", args)
			require.Nil(t, resp.Error)
			require.Len(t, resp.Result.(map[string]any)["content"].([]any), 1, "no truncation notice")
			got := fencedBody(t, resp)
			require.Len(t, got["items"], defaultDecisionsLimit)
			require.NotContains(t, got, truncatedKey)
			require.Contains(t, got, "next_cursor")
		})
	}

	// The fixture is sized like a real trail: the REST page size overflows the cap.
	resp := callTool(t, viewerCtx(), h, "list_decisions", map[string]any{"limit": respond.DecisionsPageLimit, "include_details": true})
	require.Len(t, resp.Result.(map[string]any)["content"].([]any), 2, "the oversized page is cut and noticed")
	got := fencedBody(t, resp)
	require.Contains(t, got, truncatedKey)
	require.NotContains(t, got, "next_cursor", "a cursor that would skip the cut rows is dropped")
}

// clampedTrail serves the page the limit asks for, as the repo does.
type clampedTrail fakeTrail

func (c clampedTrail) ListDecisions(ctx context.Context, ts time.Time, id string, limit int, f respond.DecisionFilter) ([]respond.AuditEvent, error) {
	events, err := fakeTrail(c).ListDecisions(ctx, ts, id, limit, f)
	return events[:min(limit, len(events))], err
}

func (c clampedTrail) DecisionsSummary(ctx context.Context) (respond.DecisionsSummary, error) {
	return fakeTrail(c).DecisionsSummary(ctx)
}

func (c clampedTrail) EscalationHotspots(ctx context.Context) ([]respond.EscalationHotspot, error) {
	return fakeTrail(c).EscalationHotspots(ctx)
}

func TestListDecisions_PagesWithTheCursor(t *testing.T) {
	events := trailEvents(2)
	fx := newDecisionFixture(fakeTrail{events: events}, fakeQueue{})

	page := fencedBody(t, callTool(t, viewerCtx(), fx.h, "list_decisions", map[string]any{"limit": 2, "include_details": true}))
	require.Equal(t, 2, *fx.gotLim)
	cursor, ok := page["next_cursor"].(string)
	require.True(t, ok, "a full page carries next_cursor")
	rest := restBody(t, fx.rest.ListDecisions, "/api/decisions?limit=2")
	require.Equal(t, detailsAsObjects(t, rest), any(page))

	next := fencedBody(t, callTool(t, viewerCtx(), fx.h, "list_decisions", map[string]any{"limit": 5, "cursor": cursor}))
	require.NotContains(t, next, "next_cursor", "a short page is the last one")
}

// target_id, outcome and action_class reach the trail's own query, so a
// filtered page is not a filter over a page already cut.
func TestListDecisions_FiltersReachTheTrail(t *testing.T) {
	var filter respond.DecisionFilter
	fx := newDecisionFixture(fakeTrail{events: trailEvents(1), gotFilter: &filter}, fakeQueue{})
	fencedBody(t, callTool(t, viewerCtx(), fx.h, "list_decisions", map[string]any{"target_id": "fa", "outcome": "needs_action", "action_class": "isolate"}))
	require.Equal(t, respond.DecisionFilter{TargetID: "fa", Outcome: "needs_action", ActionClass: "isolate"}, filter)

	requireRPCError(t, callTool(t, viewerCtx(), fx.h, "list_decisions", map[string]any{"outcome": "approved"}), codeInvalidParams)
	requireRPCError(t, callTool(t, viewerCtx(), fx.h, "list_decisions", map[string]any{"action_class": "nuke"}), codeInvalidParams)
}

// A details record that is not JSON is kept as a string, never dropped.
func TestDecisionsPage_KeepsDetailsThatAreNotAnObject(t *testing.T) {
	page := decisionsPage(respond.DecisionsPage{Items: []respond.DecisionResponse{{ID: "d1", Details: "legacy text"}, {ID: "d2", Details: `{"a":1}`}}}, true)
	require.JSONEq(t, `"legacy text"`, string(page.Items[0].Details))
	require.JSONEq(t, `{"a":1}`, string(page.Items[1].Details))
	lean := decisionsPage(respond.DecisionsPage{Items: []respond.DecisionResponse{{ID: "d1", Details: `{"a":1}`, TargetRemediation: "fix"}}}, false)
	require.Nil(t, lean.Items[0].Details)
	require.Empty(t, lean.Items[0].TargetRemediation)
}

func TestListDecisions_InvalidParams(t *testing.T) {
	fx := newDecisionFixture(fakeTrail{events: trailEvents(1)}, fakeQueue{})
	for name, args := range map[string]map[string]any{
		"negative limit":      {"limit": -1},
		"details not a bool":  {"include_details": "yes"},
		"limit over the page": {"limit": respond.DecisionsPageLimit + 1},
		"limit not a number":  {"limit": "ten"},
		"cursor not a string": {"cursor": 5},
		"foreign cursor":      {"cursor": "not-a-cursor!"},
	} {
		t.Run(name, func(t *testing.T) {
			requireRPCError(t, callTool(t, viewerCtx(), fx.h, "list_decisions", args), codeInvalidParams)
		})
	}
	require.Empty(t, fx.log.got(), "invalid params never reach the trail")
}

func TestGetDecisionsSummary_MatchesREST(t *testing.T) {
	summary := respond.DecisionsSummary{
		Total: 10, Observed: 6, Escalated: 3, Parked: 1, QuickWins: 2, UniqueResources: 4,
		ActionClasses: map[string]int{"observe": 6}, ConfidenceBands: map[string]int{"high": 7},
	}
	hotspots := []respond.EscalationHotspot{{TargetID: "fa", Count: 4, Latest: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}}
	fx := newDecisionFixture(fakeTrail{summary: summary, hotspots: hotspots}, fakeQueue{})

	got := fencedBody(t, callTool(t, viewerCtx(), fx.h, "get_decisions_summary", nil))
	rest := restBody(t, fx.rest.DecisionsSummary, "/api/decisions/summary")
	require.Equal(t, rest, any(got))
	require.EqualValues(t, 10, got["total"])
	require.Equal(t, "Public bucket", got["hotspots"].([]any)[0].(map[string]any)["target_title"])
}

func TestDecisionTools_TrailFailureIsAnError(t *testing.T) {
	fx := newDecisionFixture(fakeTrail{err: errors.New("clickhouse down")}, fakeQueue{})
	requireToolError(t, callTool(t, viewerCtx(), fx.h, "list_decisions", nil))
	requireToolError(t, callTool(t, viewerCtx(), fx.h, "get_decisions_summary", nil))
}

func TestGetReviewQueue_MatchesTheRESTShapeAndKeepsBlastRadiusKnownness(t *testing.T) {
	fx := newDecisionFixture(fakeTrail{}, fakeQueue{items: queueItems()})

	got := fencedBody(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", nil))
	n := len(queueItems())
	want, err := govern.NewQueueResponse(govern.Queue{Items: queueItems(), DecisionsTotal: n, DecisionsRead: n}, "", defaultQueueLimit)
	require.NoError(t, err)
	require.EqualValues(t, govern.SummarizeQueue(queueItems()).Verdicts, got["verdicts"], "Home's verdict count")
	require.Equal(t, false, got["verdicts_lower_bound"], "a complete scan's count is exact")
	delete(got, "verdicts")
	delete(got, "verdicts_lower_bound")
	require.Equal(t, asMap(t, want), got)
	first := got["items"].([]any)[0].(map[string]any)
	require.Equal(t, false, first["blast_radius_known"], "an unmeasured blast radius is not small")
	require.Equal(t, "", *fx.class)

	fencedBody(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", map[string]any{"action_class": "modify"}))
	require.Equal(t, "modify", *fx.class, "the filter reaches the service")
}

// A cut scan builds clusters from the decisions it read only, so total and
// verdicts are floors and say so, never the whole queue.
func TestGetReviewQueue_ACutScanCountsAreLowerBounds(t *testing.T) {
	fx := newDecisionFixture(fakeTrail{}, fakeQueue{items: queueItems(), pending: 3000})
	got := fencedBody(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", nil))
	require.Equal(t, true, got["truncated"])
	require.Equal(t, true, got["total_lower_bound"])
	require.Equal(t, true, got["verdicts_lower_bound"])
	require.EqualValues(t, govern.SummarizeQueue(queueItems()).Verdicts, got["verdicts"])
	require.Equal(t, "next-scan", got["next_scan_cursor"], "a cut scan says where to read past its cap")
}

// scan_cursor reaches the service, so the decisions past the scan cap are
// readable; one the queue did not issue is invalid params.
func TestGetReviewQueue_ScanCursorReadsPastTheCap(t *testing.T) {
	scan := ""
	fx := newDecisionFixture(fakeTrail{}, fakeQueue{items: queueItems(), gotScan: &scan})
	fencedBody(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", map[string]any{"scan_cursor": "next-scan"}))
	require.Equal(t, "next-scan", scan)

	bad := newDecisionFixture(fakeTrail{}, fakeQueue{err: fmt.Errorf("Queue: %w", govern.ErrInvalidQueuePage)})
	requireRPCError(t, callTool(t, viewerCtx(), bad.h, "get_review_queue", map[string]any{"scan_cursor": "garbled"}), codeInvalidParams)
}

// The queue pages: every cluster is read once across the pages, total counts
// them all, and the last page carries no cursor.
func TestGetReviewQueue_PagesEveryCluster(t *testing.T) {
	items := queueItems()
	require.Greater(t, len(items), 1)
	fx := newDecisionFixture(fakeTrail{}, fakeQueue{items: items})
	var seen []string
	cursor := ""
	for range len(items) + 1 {
		args := map[string]any{"limit": 1}
		if cursor != "" {
			args["cursor"] = cursor
		}
		got := fencedBody(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", args))
		require.EqualValues(t, len(items), got["total"])
		for _, it := range got["items"].([]any) {
			seen = append(seen, it.(map[string]any)["cluster_key"].(string))
		}
		next, more := got["next_cursor"].(string)
		if !more {
			break
		}
		cursor = next
	}
	want := make([]string, len(items))
	for i, it := range items {
		want[i] = it.ClusterKey
	}
	require.Equal(t, want, seen)
}

func TestGetReviewQueue_InvalidParamsAndFailure(t *testing.T) {
	fx := newDecisionFixture(fakeTrail{}, fakeQueue{items: queueItems()})
	requireRPCError(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", map[string]any{"action_class": "format_disk"}), codeInvalidParams)
	requireRPCError(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", map[string]any{"action_class": 3}), codeInvalidParams)
	requireRPCError(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", map[string]any{"limit": 0}), codeInvalidParams)
	requireRPCError(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", map[string]any{"limit": 1000}), codeInvalidParams)
	require.Empty(t, fx.log.got())
	stale := fencedBody(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", map[string]any{"cursor": "99"}))
	require.Equal(t, true, stale["cursor_stale"], "a cursor the queue cannot place starts over, saying so")

	failing := newDecisionFixture(fakeTrail{}, fakeQueue{err: errors.New("pg down")})
	requireToolError(t, callTool(t, viewerCtx(), failing.h, "get_review_queue", nil))
}

// The queue is read only: the tools reach the trail and the queue by read
// methods alone, and no tool resolves, approves or denies.
func TestDecisionTools_NeverMutate(t *testing.T) {
	fx := newDecisionFixture(fakeTrail{events: trailEvents(1)}, fakeQueue{items: queueItems()})
	for _, name := range []string{"get_decisions_summary", "list_decisions", "get_review_queue"} {
		for _, ctx := range []context.Context{viewerCtx(), adminCtx()} {
			require.Nil(t, callTool(t, ctx, fx.h, name, nil).Error, name)
		}
	}
	for _, called := range fx.log.got() {
		require.Contains(t, []string{"ListDecisions", "DecisionsSummary", "EscalationHotspots", "Queue"}, called)
	}
	for _, tl := range listedTools(t, adminCtx(), fx.h) {
		require.NotContains(t, []string{"resolve_queue", "approve_decision", "deny_decision", "resolve_decision"}, tl)
	}
}

func TestDecisionTools_RefusedToAccountLimitedCallers(t *testing.T) {
	fx := newDecisionFixture(fakeTrail{events: trailEvents(1)}, fakeQueue{items: queueItems()})
	for _, name := range []string{"get_decisions_summary", "list_decisions", "get_review_queue"} {
		requireRefusedWhenScoped(t, fx.h, scopedViewer(), name, nil)
	}
}

// A cold start reads as one on every decision tool, never as a bare
// "insufficient": the trail row, the summary tally and the queue card.
func TestDecisionTools_LabelColdStart(t *testing.T) {
	events := []respond.AuditEvent{{ID: "d1", TS: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC), Action: "decision", TargetID: "f1",
		Details: `{"action_class":"modify","confidence_band":"insufficient","sample_count":0,"escalation_reason":"insufficient_confidence"}`}}
	summary := respond.DecisionsSummary{Escalated: 258, ConfidenceReasons: map[string]int{"cold_start": 258}, ColdStartEscalations: 258}
	items := []govern.QueueItem{{ClusterKey: "c|modify", ActionClass: "modify", ConfidenceBand: "insufficient", ConfidenceKnown: true, ConfidenceReason: "cold_start"}}
	fx := newDecisionFixture(fakeTrail{events: events, summary: summary}, fakeQueue{items: items})

	page := fencedBody(t, callTool(t, viewerCtx(), fx.h, "list_decisions", nil))
	require.Equal(t, "cold_start", page["items"].([]any)[0].(map[string]any)["confidence_reason"])
	sum := fencedBody(t, callTool(t, viewerCtx(), fx.h, "get_decisions_summary", nil))
	require.EqualValues(t, 258, sum["cold_start_escalations"])
	queue := fencedBody(t, callTool(t, viewerCtx(), fx.h, "get_review_queue", nil))
	require.Equal(t, "cold_start", queue["items"].([]any)[0].(map[string]any)["confidence_reason"])
}
