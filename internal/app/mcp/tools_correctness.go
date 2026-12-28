package mcp

// The correctness tools (ADR 114): an agent or a person reports that one of
// Vulngraph's answers is wrong, an admin confirms it and pins it as a truth
// case, and the truths lane re-checks every truth case after each deploy and
// every 30 minutes. Nothing here changes a score, a finding, a suppression or
// a belief, and nothing runs a cloud action: a truth case only reads.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/correctness"
)

// Correctness is the correctness reports and truth cases.
// *correctness.Service implements it.
type Correctness interface {
	Report(ctx context.Context, in correctness.NewReport) (correctness.Report, error)
	Get(ctx context.Context, id string) (correctness.Report, *correctness.TruthCase, error)
	List(ctx context.Context, f correctness.ReportFilter) ([]correctness.Report, bool, error)
	Move(ctx context.Context, id, to, note, fixProposalID string) (correctness.Report, error)
	Pin(ctx context.Context, in correctness.NewTruthCase) (correctness.TruthCase, error)
	Cases(ctx context.Context, f correctness.CaseFilter) ([]correctness.TruthCase, bool, error)
	RecheckNow(ctx context.Context, ids []string, limit int) (correctness.RecheckResult, error)
	Unpin(ctx context.Context, id string) error
}

const (
	toolReportIncorrect      = "report_incorrect"
	toolListCorrectness      = "list_correctness_reports"
	toolGetCorrectness       = "get_correctness_report"
	toolUpdateCorrectness    = "update_correctness_report"
	toolPinTruthCase         = "pin_truth_case"
	toolRecheckTruthCases    = "recheck_truth_cases"
	toolListTruthCases       = "list_truth_cases"
	toolUnpinTruthCase       = "unpin_truth_case"
	correctnessInstructions  = "When a person says an answer is wrong, or you find one wrong while checking it live, file it with report_incorrect: what Vulngraph says, what is true, and the evidence. "
	correctnessPrivacyClause = "Reports stay in this instance's database; they name real ids, so never copy them to a public tracker. "
)

// correctnessError maps the service's errors: what the caller can fix by
// changing its call is invalid params, what its role may not do is
// forbidden, and a spent budget is rate limited (call maps it).
func correctnessError(tool string, err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, correctness.ErrRateLimited):
		return err
	case errors.Is(err, correctness.ErrForbidden):
		return fmt.Errorf("%w: %s", errAgentRefused, correctness.Reason(err))
	case errors.Is(err, correctness.ErrInvalid), errors.Is(err, correctness.ErrNotFound),
		errors.Is(err, correctness.ErrWrongState), errors.Is(err, correctness.ErrTooMany):
		return fmt.Errorf("%w: %s", errInvalidParams, correctness.Reason(err))
	}
	return fmt.Errorf("%s: %w", tool, err)
}

// probeCatalogue names each probe, its subject and its fields, for the
// pin_truth_case description.
func probeCatalogue() string {
	var b strings.Builder
	for i, p := range correctness.Probes() {
		if i > 0 {
			b.WriteString("; ")
		}
		fields := "any field path"
		if p.Fields != nil {
			fields = strings.Join(p.Fields, ", ")
		}
		fmt.Fprintf(&b, "%s (%s; fields: %s): %s", p.Name, p.Subject, fields, p.About)
	}
	return b.String()
}

func reportViews(rs []correctness.Report) []correctness.ReportResponse {
	out := make([]correctness.ReportResponse, len(rs))
	for i, r := range rs {
		out[i] = correctness.ToReportResponse(r, nil)
	}
	return out
}

// WithCorrectness registers the correctness tools. update_correctness_report
// and pin_truth_case check the admin role themselves, since the MCP endpoint
// authenticates but does not gate on role; the service checks it again.
func (h *Handler) WithCorrectness(svc Correctness) *Handler {
	h.register(tool{
		Name:        toolReportIncorrect,
		Annotations: annWrite,
		Description: "Report that one of Vulngraph's answers is wrong: subject_kind (finding, asset or edge; an edge's subject_id is <src_id>|<edge_type>|<dst_id>), " +
			"the claim Vulngraph makes, the truth you expect, and the evidence (text, and up to " + fmt.Sprint(correctness.MaxLinks) + " http(s) links, stored and never fetched). " +
			"It goes to one queue of reports, status reported, for an admin to verify. A report is not a verdict: it changes no score, finding, suppression or belief. " +
			correctnessPrivacyClause + "Any signed-in role; rate-limited per user, and at most " + fmt.Sprint(correctness.MaxOpenReportsPerReporter) + " open reports per reporter.",
		InputSchema: objSchema(map[string]any{
			"subject_kind": map[string]any{"type": "string", "enum": []string{correctness.SubjectFinding, correctness.SubjectAsset, correctness.SubjectEdge}, "description": "what the wrong answer is about"},
			"subject_id":   strProp("the finding id, the asset id, or for an edge <src_id>|<edge_type>|<dst_id>"),
			"claim":        strProp(fmt.Sprintf("what Vulngraph says, 1-%d characters", correctness.MaxClaimRunes)),
			"expected":     strProp(fmt.Sprintf("what is true instead, 1-%d characters", correctness.MaxExpectedRunes)),
			"evidence":     strProp(fmt.Sprintf("how you know: what you read live, and where (up to %d characters)", correctness.MaxEvidenceRunes)),
			"links":        strListProp("evidence links, absolute http or https URLs"),
		}, "subject_kind", "subject_id", "claim", "expected"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			r, err := svc.Report(ctx, correctness.NewReport{
				SubjectKind: strArg(args, "subject_kind"), SubjectID: strArg(args, "subject_id"), Claim: strArg(args, "claim"),
				Expected: strArg(args, "expected"), Evidence: strArg(args, "evidence"), Links: strListArg(args, "links"),
			})
			if err != nil {
				return nil, correctnessError(toolReportIncorrect, err)
			}
			return correctness.ToReportResponse(r, nil), nil
		},
	})
	h.register(tool{
		Name:        toolListCorrectness,
		Annotations: annRead,
		Description: "Correctness reports, newest first, optionally by status (" + strings.Join(correctness.ReportStatuses, ", ") + ") and subject_id, as {items, returned, truncated}: " +
			"truncated true means the read reached limit, so more may exist; narrow by status or subject_id to read them. regressions counts how often a fixed answer went wrong again. Any signed-in role.",
		InputSchema: objSchema(map[string]any{
			"statuses":   strListProp("statuses to include; empty is all"),
			"subject_id": strProp("only reports about this subject"),
			"limit":      intProp(fmt.Sprintf("at most this many (1-%d, default %d; outside that is refused)", correctness.MaxListLimit, correctness.DefaultListLimit)),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			limit, err := limitArg(args, correctness.DefaultListLimit, correctness.MaxListLimit)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolListCorrectness, err)
			}
			rs, more, err := svc.List(ctx, correctness.ReportFilter{Statuses: strListArg(args, "statuses"), SubjectID: strArg(args, "subject_id"), Limit: limit})
			if err != nil {
				return nil, correctnessError(toolListCorrectness, err)
			}
			return map[string]any{"items": reportViews(rs), "returned": len(rs), "truncated": more}, nil
		},
	})
	h.register(tool{
		Name:        toolGetCorrectness,
		Annotations: annRead,
		Description: "One correctness report with its truth case, if it was pinned: the probe, field, predicate and expected value, its state " +
			"(pending: never passed yet; passing; regressed: passed once and fails now; stale true on a passing case means its last 3 runs were unknown, so the pass at last_pass_at is no longer being observed), and its last scheduled run (last_result pass, fail or unknown; unknown is never a pass) and history. Any signed-in role.",
		InputSchema: objSchema(map[string]any{"report_id": strProp("the report id")}, "report_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			if strArg(args, "report_id") == "" {
				return nil, fmt.Errorf("%s: %w: report_id is required", toolGetCorrectness, errInvalidParams)
			}
			r, c, err := svc.Get(ctx, strArg(args, "report_id"))
			if err != nil {
				return nil, correctnessError(toolGetCorrectness, err)
			}
			return correctness.ToReportResponse(r, c), nil
		},
	})
	h.register(tool{
		Name:        toolUpdateCorrectness,
		Annotations: annDestructiveWrite,
		Description: "Move a correctness report through its lifecycle by hand: reported to verifying, confirmed or refuted; verifying to confirmed or refuted; " +
			"confirmed to fix_proposed (fix_proposal_id names the code_fix proposal that fixes it, which still needs a person's yes), fixed_pending_deploy or refuted; " +
			"fix_proposed to fixed_pending_deploy or confirmed; fixed_pending_deploy to confirmed; refuted back to verifying. passing is never set by hand: only a truth case's observed pass earns it, " +
			"and a regression moves it back to confirmed. Changes no score, finding or suppression. Admin only.",
		InputSchema: objSchema(map[string]any{
			"report_id":       strProp("the report id"),
			"status":          strProp("the status to move it to"),
			"note":            strProp(fmt.Sprintf("why, up to %d characters", correctness.MaxNoteRunes)),
			"fix_proposal_id": strProp("with status fix_proposed: the code_fix proposal that fixes it"),
		}, "report_id", "status"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			if user, ok := auth.UserFromContext(ctx); !ok || user.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			r, err := svc.Move(ctx, strArg(args, "report_id"), strArg(args, "status"), strArg(args, "note"), strArg(args, "fix_proposal_id"))
			if err != nil {
				return nil, correctnessError(toolUpdateCorrectness, err)
			}
			return correctness.ToReportResponse(r, nil), nil
		},
	})
	h.register(tool{
		Name:        toolPinTruthCase,
		Annotations: annWrite,
		Description: "Pin a confirmed correctness report as a truth case: a probe from a fixed allowlist, a field, a predicate (" + strings.Join(correctness.Predicates, ", ") +
			") and the expected value. The truths lane re-runs it after each deploy and every 30 minutes, so a fixed answer that goes wrong again shows as regressed. " +
			"A probe that cannot read, or a field absent from what it reads, is unknown for every predicate; a field Vulngraph marks not measured passes only is_unknown; equals and not_equals are unknown on a lower-bound count, a list, an object or another JSON type. The field is read once when pinned, and a path the read does not carry is refused. One case per report, at most " + fmt.Sprint(correctness.MaxTruthCases) + " in all. " +
			"subject_id is optional: empty reads the report's own subject, which must be of the probe's kind. Probes: " + probeCatalogue() + ". Admin only.",
		InputSchema: objSchema(map[string]any{
			"report_id": strProp("the confirmed report"),
			"probe":     strProp("the probe to run"),
			"field":     strProp("the probe's field, or for finding_context a dotted field path"),
			"predicate": map[string]any{"type": "string", "enum": correctness.Predicates, "description": "how the observed value is compared with expected"},
			"expected": map[string]any{"type": []string{"string", "number", "boolean"},
				"description": "the expected value: a number for at_least, omitted for is_unknown"},
			"subject_id": strProp("the subject the probe reads, when not the report's own (an edge is <src_id>|<edge_type>|<dst_id>)"),
		}, "report_id", "probe", "field", "predicate"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			if user, ok := auth.UserFromContext(ctx); !ok || user.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			c, err := svc.Pin(ctx, correctness.NewTruthCase{
				ReportID: strArg(args, "report_id"), Probe: strArg(args, "probe"), Field: strArg(args, "field"),
				Predicate: strArg(args, "predicate"), Expected: args["expected"], SubjectID: strArg(args, "subject_id"),
			})
			if err != nil {
				return nil, correctnessError(toolPinTruthCase, err)
			}
			return correctness.ToTruthCaseResponse(c), nil
		},
	})
	h.register(tool{
		Name:        toolRecheckTruthCases,
		Annotations: annRead,
		Description: "Run truth cases' probes now and return pass, fail or unknown per case, with what was observed: unknown means the probe could not read, or Vulngraph marks the field not measured, and is never a pass. " +
			"Read-only: it records nothing and moves no state (the scheduled re-check does). case_ids picks cases (up to " + fmt.Sprint(correctness.MaxRecheckNow) + "); without it, the first limit cases. " +
			"total_cases counts matching cases and truncated says whether limit excluded some. Any signed-in role; each case costs one token of a per-user budget.",
		InputSchema: objSchema(map[string]any{
			"case_ids": strListProp("truth case ids to run; empty runs the first limit"),
			"limit":    intProp(fmt.Sprintf("at most this many (1-%d, default %d; outside that is refused)", correctness.MaxRecheckNow, correctness.MaxRecheckNow)),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			limit, err := limitArg(args, correctness.MaxRecheckNow, correctness.MaxRecheckNow)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolRecheckTruthCases, err)
			}
			os, err := svc.RecheckNow(ctx, strListArg(args, "case_ids"), limit)
			if err != nil {
				return nil, correctnessError(toolRecheckTruthCases, err)
			}
			return correctness.ToRecheckResponse(os), nil
		},
	})
	h.register(tool{
		Name:        toolUnpinTruthCase,
		Annotations: annDestructiveWrite,
		Description: "Delete a truth case, so it is no longer re-checked and its place under the " + fmt.Sprint(correctness.MaxTruthCases) +
			"-case cap is free. The report keeps its status; pin it again with pin_truth_case. Admin only.",
		InputSchema: objSchema(map[string]any{"case_id": strProp("the truth case id")}, "case_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			if user, ok := auth.UserFromContext(ctx); !ok || user.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			id := strArg(args, "case_id")
			if err := svc.Unpin(ctx, id); err != nil {
				return nil, correctnessError(toolUnpinTruthCase, err)
			}
			return map[string]any{"case_id": id, "deleted": true}, nil
		},
	})
	h.register(tool{
		Name:        toolListTruthCases,
		Annotations: annRead,
		Description: "Truth cases, oldest first, optionally by state (" + strings.Join(correctness.CaseStates, ", ") + "), with each one's last scheduled run and stale (a passing case whose last 3 runs were unknown), as {items, returned, truncated}: " +
			"truncated true means more exist; narrow by state to read them. Any signed-in role.",
		InputSchema: objSchema(map[string]any{
			"states": strListProp("states to include; empty is all"),
			"limit":  intProp(fmt.Sprintf("at most this many (1-%d, default %d; outside that is refused)", correctness.MaxListLimit, correctness.DefaultListLimit)),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			limit, err := limitArg(args, correctness.DefaultListLimit, correctness.MaxListLimit)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolListTruthCases, err)
			}
			cs, more, err := svc.Cases(ctx, correctness.CaseFilter{States: strListArg(args, "states"), Limit: limit})
			if err != nil {
				return nil, correctnessError(toolListTruthCases, err)
			}
			out := make([]correctness.TruthCaseResponse, len(cs))
			for i, c := range cs {
				out[i] = correctness.ToTruthCaseResponse(c)
			}
			return map[string]any{"items": out, "returned": len(cs), "truncated": more}, nil
		},
	})
	return h
}
