//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/invariants"
	"github.com/vulngraph/vulngraph/internal/invariants/estate"
)

// read performs one catalogue call as a caller: "mcp <tool>" with its args,
// or "GET <path>". A limited key reads REST as the session would not: it is
// refused there, so its REST side is read as the session.
func (h *harness) read(ctx context.Context, c caller, call invariants.Call) (any, error) {
	if tool, ok := strings.CutPrefix(call.Call, invariants.SurfaceMCPPrefix); ok {
		args := map[string]any{}
		for k, v := range call.Args {
			if s, ok := v.(string); ok {
				v = h.fill(s)
			}
			args[k] = v
		}
		return h.mcp(ctx, c, tool, args)
	}
	path, ok := strings.CutPrefix(call.Call, invariants.SurfaceGETPrefix)
	if !ok {
		return nil, fmt.Errorf("unknown call %q", call.Call)
	}
	if c.mcpOnly {
		c = h.callers[invariants.CallerSession]
	}
	code, doc, err := h.get(ctx, c, h.fill(path))
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d %v", path, code, doc)
	}
	return doc, nil
}

// fill substitutes the placeholders a catalogue call may hold.
func (h *harness) fill(s string) string {
	return strings.NewReplacer("{finding_id}", url.PathEscape(estate.DecisionFindingID(0)), "{decision_id}", url.PathEscape(estate.DecisionAuditID), "{id}", url.PathEscape(estate.DecisionAuditID)).Replace(s)
}

func at(doc any, path string) any {
	if path == "" || path == "$" {
		return doc
	}
	m := invariants.Resolve(doc, path)
	if len(m) == 0 {
		return nil
	}
	return m[0].Value
}

// checkParity runs every parity row under its callers.
func (h *harness) checkParity(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, row := range h.cat.Parity.Rows {
		id := "P:" + row.ID
		if row.Rel == invariants.RelRelational {
			check, ok := h.relational()[row.Check]
			if !ok {
				h.report.Fail(id, "no relational check named "+row.Check)
				continue
			}
			h.guarded(ctx, id, func() string { return check(ctx) })
			continue
		}
		callers := []string{row.Caller}
		if row.Caller == invariants.CallerAll || row.Caller == invariants.CallerUnlimited {
			callers = []string{invariants.CallerSession, invariants.CallerKey}
			if !row.Generated && row.Caller == invariants.CallerAll {
				callers = append(callers, invariants.CallerAccountKey)
			}
		}
		ignore := row.Ignore
		if len(ignore) == 0 {
			ignore = invariants.DefaultParityIgnore
		}
		if row.Generated {
			row = h.samePage(row)
		}
		h.guarded(ctx, id, func() string {
			var details []string
			for _, name := range callers {
				c := h.callers[name]
				a, err := h.read(ctx, c, row.A)
				var rpc *rpcError
				if errors.As(err, &rpc) && (rpc.code == rpcRefused || name == invariants.CallerAccountKey) {
					continue // a refusal (session-only tool, scoped key) is an answer, not a disagreement
				}
				if err != nil {
					details = append(details, name+": A: "+err.Error())
					continue
				}
				b, err := h.read(ctx, c, row.B)
				if err != nil {
					details = append(details, name+": B: "+err.Error())
					continue
				}
				if d := compareRow(row, a, b, ignore); d != "" {
					details = append(details, name+": "+d)
				}
			}
			return strings.Join(details, "; ")
		})
	}
}

// rpcRefused is the MCP refusal: the caller may not use the tool.
const rpcRefused = -32001

// samePage gives a generated row's two sides the same page size when both
// take one: MCP and REST default to different pages by design, and the row
// compares answers, not defaults.
func (h *harness) samePage(row invariants.ParityRow) invariants.ParityRow {
	tool := strings.TrimPrefix(row.A.Call, invariants.SurfaceMCPPrefix)
	route := strings.TrimPrefix(row.B.Call, invariants.SurfaceGETPrefix)
	if route, _, _ = strings.Cut(route, "?"); !slices.Contains(h.spec.QueryParams(route), "limit") {
		return row
	}
	for _, t := range h.surfaces.Tools {
		if t.Name == tool && slices.Contains(t.Args, "limit") {
			args := map[string]any{"limit": 50}
			for k, v := range row.A.Args {
				args[k] = v
			}
			row.A.Args = args
			sep := "?"
			if strings.Contains(row.B.Call, "?") {
				sep = "&"
			}
			row.B.Call += sep + "limit=50"
		}
	}
	return row
}

func compareRow(row invariants.ParityRow, a, b any, ignore []string) string {
	av, bv := at(a, row.A.Path), at(b, row.B.Path)
	av = invariants.Unwrap(av, bv)
	if row.ID == "as_get:list_decisions:/api/decisions" {
		normalizeDecisionDetails(bv)
	}
	switch row.Rel {
	case invariants.RelSetEq:
		return invariants.SetDiff(invariants.Keys(av, "$", row.SetKey), invariants.Keys(bv, "$", row.SetKey), false)
	case invariants.RelSubset:
		return invariants.SetDiff(invariants.Keys(av, "$", row.SetKey), invariants.Keys(bv, "$", row.SetKey), true)
	case invariants.RelEqUnlessLowerBound:
		if invariants.LowerBound(a) || invariants.LowerBound(b) {
			return ""
		}
	}
	return invariants.Diff(av, bv, ignore)
}

func normalizeDecisionDetails(doc any) {
	rows, _ := at(doc, "items").([]any)
	for _, item := range rows {
		row, _ := item.(map[string]any)
		text, ok := row["details"].(string)
		if !ok || (!strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[")) {
			continue
		}
		var value any
		if json.Unmarshal([]byte(text), &value) == nil {
			row["details"] = value
		}
	}
}

func TestDecisionParityDetails(t *testing.T) {
	row := invariants.ParityRow{ID: "as_get:list_decisions:/api/decisions", Rel: invariants.RelEq}
	a := map[string]any{"items": []any{map[string]any{"details": map[string]any{"outcome": "parked"}}}}
	b := map[string]any{"items": []any{map[string]any{"details": `{"outcome":"parked"}`}}}
	require.Empty(t, compareRow(row, a, b, nil))
	b = map[string]any{"items": []any{map[string]any{"details": `{"outcome":"other"}`}}}
	require.NotEmpty(t, compareRow(row, a, b, nil))
}

// relational are the checks parity.yaml names that compare one surface with
// a fact rather than with another surface.
func (h *harness) relational() map[string]func(context.Context) string {
	s := h.callers[invariants.CallerSession]
	return map[string]func(context.Context) string{
		"roles_referenced_not_collected": func(ctx context.Context) string {
			doc, err := h.read(ctx, s, invariants.Call{Call: "GET /api/identity/summary"})
			if err != nil {
				return err.Error()
			}
			// The estate's workloads run as exactly one role the inventory
			// does not hold (estate.MissingRoleARN).
			if got := findNumber(doc, "roles_referenced_not_collected"); got != 1 {
				return fmt.Sprintf("roles_referenced_not_collected = %v, the estate has 1 (%s)", got, estate.MissingRoleARN)
			}
			return ""
		},
		"sink_out_edges_unmeasured": func(ctx context.Context) string {
			doc, err := h.mcp(ctx, h.callers[invariants.CallerKey], "get_asset_context", map[string]any{"asset_id": estate.SinkBucket, "direction": "out"})
			if err != nil {
				return err.Error()
			}
			known, _ := at(doc, "blast_radius_known").(bool)
			floor, _ := at(doc, "blast_radius_lower_bound").(bool)
			count := findNumber(doc, "blast_radius_count")
			if list, ok := at(doc, "blast_radius").([]any); ok && count < 0 {
				count = float64(len(list))
			}
			if known && !floor && count == 0 {
				return "the walk out of a blast sink reads as a measured 0, with nothing saying the walk stops at the sink"
			}
			return ""
		},
		"image_own_findings": func(ctx context.Context) string {
			var details []string
			list, err := h.read(ctx, s, invariants.Call{Call: "GET /api/assets?type=container_image&limit=200"})
			if err != nil {
				return err.Error()
			}
			for _, m := range invariants.Resolve(list, "items[*]") {
				item, _ := m.Value.(map[string]any)
				id := fmt.Sprint(item["id"])
				page, err := h.read(ctx, s, invariants.Call{Call: "GET /api/assets/" + url.PathEscape(id)})
				if err != nil {
					details = append(details, id+": "+err.Error())
					continue
				}
				// The image's own findings are on both. finding_count is
				// compared only where both sides say it is measured: a list row
				// does not roll an image's packages in (risk_known false).
				if fmt.Sprint(item["own_finding_count"]) != fmt.Sprint(at(page, "own_finding_count")) {
					details = append(details, fmt.Sprintf("%s own_finding_count: list %v, page %v", id, item["own_finding_count"], at(page, "own_finding_count")))
				}
				if item["risk_known"] == true && at(page, "risk_known") == true && fmt.Sprint(item["finding_count"]) != fmt.Sprint(at(page, "finding_count")) {
					details = append(details, fmt.Sprintf("%s finding_count: list %v, page %v", id, item["finding_count"], at(page, "finding_count")))
				}
			}
			return strings.Join(details, "; ")
		},
		"queue_entries_open": func(ctx context.Context) string {
			doc, err := h.read(ctx, s, invariants.Call{Call: "GET /api/queue?limit=200"})
			if err != nil {
				return err.Error()
			}
			var details []string
			for _, id := range stringsAt(doc, "finding_id", "finding_ids") {
				f, err := h.read(ctx, s, invariants.Call{Call: "GET /api/findings/" + url.PathEscape(id)})
				if err != nil {
					details = append(details, id+": "+err.Error())
					continue
				}
				if at(f, "resolved_at") != nil && at(f, "type") != "threat" {
					details = append(details, id+" is resolved")
				}
			}
			return strings.Join(details[:min(len(details), 10)], "; ")
		},
		"risk_ge_worst_finding": func(ctx context.Context) string {
			doc, err := h.read(ctx, s, invariants.Call{Call: "GET /api/assets?limit=200"})
			if err != nil {
				return err.Error()
			}
			var details []string
			for _, m := range invariants.Resolve(doc, "items[*]") {
				item, _ := m.Value.(map[string]any)
				risk, rok := item["risk_score"].(float64)
				worst, wok := item["max_score"].(float64)
				if rok && wok && risk < worst {
					details = append(details, fmt.Sprintf("%v: risk %v below its worst finding %v", item["id"], risk, worst))
				}
			}
			return strings.Join(details, "; ")
		},
		"limit_bounds_list":            func(ctx context.Context) string { return h.limitsBound(ctx) },
		"scoped_drift_unknown_account": h.scopedDriftUnknownAccount,
		"queue_verdicts_match_summary": func(ctx context.Context) string {
			doc, err := h.mcp(ctx, h.callers[invariants.CallerKey], "get_review_queue", map[string]any{"limit": 200})
			if err != nil {
				return err.Error()
			}
			sum, err := h.read(ctx, s, invariants.Call{Call: "GET /api/queue/summary"})
			if err != nil {
				return err.Error()
			}
			var details []string
			for _, k := range []string{"verdicts", "verdicts_lower_bound"} {
				if at(doc, k) == nil || fmt.Sprint(at(doc, k)) != fmt.Sprint(at(sum, k)) {
					details = append(details, fmt.Sprintf("%s: get_review_queue %v, GET /api/queue/summary %v", k, at(doc, k), at(sum, k)))
				}
			}
			return strings.Join(details, "; ")
		},
	}
}

// scopedDriftUnknownAccount: the changes with no account (GitHub's), which a
// key limited to one account is not shown, are counted in unknown_account on
// every drift surface it reads, as many as REST holds.
func (h *harness) scopedDriftUnknownAccount(ctx context.Context) string {
	s, scoped := h.callers[invariants.CallerSession], h.callers[invariants.CallerAccountKey]
	view, err := h.read(ctx, s, invariants.Call{Call: "GET /api/drift/view?since=24h"})
	if err != nil {
		return err.Error()
	}
	accountless := -1.0
	for _, m := range invariants.Resolve(view, "facets.accounts[*]") {
		if f, _ := m.Value.(map[string]any); f["value"] == "" {
			accountless, _ = f["count"].(float64)
		}
	}
	events, err := h.read(ctx, s, invariants.Call{Call: "GET /api/drift/events?since=24h&limit=500"})
	if err != nil {
		return err.Error()
	}
	listedAccountless := 0.0
	for _, m := range invariants.Resolve(events, "events[*]") {
		if e, _ := m.Value.(map[string]any); e["account_id"] == nil || e["account_id"] == "" {
			listedAccountless++
		}
	}
	if accountless <= 0 || listedAccountless == 0 {
		return fmt.Sprintf("the estate's GitHub drift has no account-less change on REST (view %v, events %v): the check has nothing to read", accountless, listedAccountless)
	}
	var details []string
	for _, c := range []struct {
		tool string
		want float64
	}{{"summarize_drift", accountless}, {"list_drift_events", listedAccountless}} {
		args := map[string]any{"since": "24h"}
		if c.tool == "list_drift_events" {
			args["limit"] = 500
		}
		doc, err := h.mcp(ctx, scoped, c.tool, args)
		if err != nil {
			details = append(details, c.tool+": "+err.Error())
			continue
		}
		if got, _ := at(doc, "unknown_account").(float64); got != c.want {
			details = append(details, fmt.Sprintf("%s for a key limited to %s: unknown_account %v, REST holds %v changes with no account", c.tool, estate.AccountA, at(doc, "unknown_account"), c.want))
		}
	}
	return strings.Join(details, "; ")
}

// limitsBound calls every read tool that takes a limit or max_* argument
// with 1 and checks its largest list holds at most one entry.
func (h *harness) limitsBound(ctx context.Context) string {
	c := h.callers[invariants.CallerKey]
	surfaces, err := invariants.Discover(invariantRepoRoot)
	if err != nil {
		return err.Error()
	}
	var details []string
	for _, tool := range surfaces.Tools {
		for _, arg := range tool.Args {
			if arg != "limit" && !strings.HasPrefix(arg, "max_") {
				continue
			}
			args := map[string]any{arg: 1}
			if slices.Contains(tool.Args, "identifier") {
				args["identifier"] = estate.BlastHub
			}
			doc, err := h.mcp(ctx, c, tool.Name, args)
			if err != nil {
				continue // a required argument this generic call cannot fill
			}
			obj, _ := doc.(map[string]any)
			for k, v := range obj {
				if list, ok := v.([]any); ok && len(list) > 1 && listFor(arg, k) {
					details = append(details, fmt.Sprintf("%s %s=1 returned %d %s", tool.Name, arg, len(list), k))
				}
			}
		}
	}
	return strings.Join(details, "; ")
}

// listFor reports whether a top-level list is the one an argument bounds:
// limit bounds the page, max_<name> the list whose key shares the name.
func listFor(arg, key string) bool {
	if arg == "limit" {
		return slices.Contains([]string{"items", "events", "results", "findings", "clusters", "assets", "decisions", "notes", "rows", "candidates", "additions"}, key)
	}
	name := strings.TrimPrefix(arg, "max_")
	return strings.Contains(key, strings.TrimSuffix(name, "_radius")) || strings.Contains(name, key)
}

func findNumber(doc any, key string) float64 {
	switch x := doc.(type) {
	case map[string]any:
		if v, ok := x[key].(float64); ok {
			return v
		}
		for _, v := range x {
			if n := findNumber(v, key); n != -1 {
				return n
			}
		}
	case []any:
		for _, v := range x {
			if n := findNumber(v, key); n != -1 {
				return n
			}
		}
	}
	return -1
}

func stringsAt(doc any, keys ...string) []string {
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				if slices.Contains(keys, k) {
					switch y := child.(type) {
					case string:
						out = append(out, y)
					case []any:
						for _, s := range y {
							out = append(out, fmt.Sprint(s))
						}
					}
				}
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(doc)
	slices.Sort(out)
	return slices.Compact(out)
}

// saysUnmeasured reports whether any companion in the document says a value
// was not measured: a *_known false, an unknown_reason, or a floor.
func saysUnmeasured(doc any) bool {
	hit := invariants.LowerBound(doc)
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				if b, ok := child.(bool); ok && !b && (k == "known" || strings.HasSuffix(k, "_known") || k == "complete" || strings.HasSuffix(k, "_complete")) {
					hit = true
				}
				if s, ok := child.(string); ok && s != "" && strings.HasSuffix(k, "unknown_reason") {
					hit = true
				}
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(doc)
	return hit
}
