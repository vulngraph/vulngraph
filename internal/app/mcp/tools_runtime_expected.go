package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
)

// mcpExpectedMaxDays is runtimeevent.AgentMaxExpiry in days: what an agent
// suggests is looked at by a person or gone within a month.
const mcpExpectedMaxDays = int(runtimeevent.AgentMaxExpiry / (24 * time.Hour))

// ExpectationWriter stores an expected mark. runtimeevent.ExpectService implements it.
type ExpectationWriter interface {
	Set(ctx context.Context, in runtimeevent.NewExpectation) (runtimeevent.Expectation, error)
}

// expectedInputErrors are the failures the caller can fix by changing its
// arguments; anything else is an internal failure.
var expectedInputErrors = []error{
	runtimeevent.ErrInvalidSource, runtimeevent.ErrInvalidRule, runtimeevent.ErrInvalidReason,
	runtimeevent.ErrExpiryMissing, runtimeevent.ErrExpiryInPast, runtimeevent.ErrExpiryTooFar,
	runtimeevent.ErrAgentExpiryTooFar, runtimeevent.ErrConfirmedMarkExists, runtimeevent.ErrTooManyMarks,
	runtimeevent.ErrRuleNotObserved, runtimeevent.ErrPodHasOwner, asset.ErrNotFound,
}

// WithRuntimeExpected registers the mark_runtime_event_expected write tool.
// Admin-only: the MCP endpoint authenticates but does not gate on role, so the
// tool enforces it from the session. Whatever it stores is a proposed mark, a
// suggestion until a person confirms it.
func (h *Handler) WithRuntimeExpected(w ExpectationWriter) *Handler {
	h.register(tool{
		Name:        "mark_runtime_event_expected",
		Annotations: annWrite,
		Description: fmt.Sprintf("Suggest that one runtime rule on one workload is expected (for example a release job that opens a shell), "+
			"with a reason. It is a suggestion a person must confirm: it never hides events, never changes a score or a decision, and "+
			"does not count as expected until a person confirms it. It lapses after expires_in_days (1-%d). The rule must have events on "+
			"the asset in the last 7 days, and for a pod that belongs to a workload you must name the workload. Admin only.", mcpExpectedMaxDays),
		InputSchema: objSchema(map[string]any{
			"asset_id":        strProp("the workload's asset id, as in the runtime events of an investigation"),
			"source":          strProp("the source: falco, tetragon, sysdig, guardduty, or vulngraph_drift for a drift signal"),
			"rule":            strProp("the rule exactly as the runtime event names it"),
			"reason":          strProp(fmt.Sprintf("why it is expected, 1-%d characters", runtimeevent.MaxReasonRunes)),
			"expires_in_days": intProp(fmt.Sprintf("days until the suggestion lapses (1-%d)", mcpExpectedMaxDays)),
		}, "asset_id", "source", "rule", "reason", "expires_in_days"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			user, ok := auth.UserFromContext(ctx)
			if !ok || user.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			assetID, _ := args["asset_id"].(string)
			source, _ := args["source"].(string)
			rule, _ := args["rule"].(string)
			reason, _ := args["reason"].(string)
			days := intArg(args, "expires_in_days", 0)
			if days < 1 || days > mcpExpectedMaxDays {
				return nil, fmt.Errorf("%w: expires_in_days must be between 1 and %d", errInvalidParams, mcpExpectedMaxDays)
			}
			by := user.Email
			if by == "" {
				by = user.ID
			}
			saved, err := w.Set(ctx, runtimeevent.NewExpectation{
				AssetID: assetID, Source: strings.TrimSpace(source), Rule: rule, Reason: reason,
				SetBy: "mcp:" + by, ExpiresAt: time.Now().Add(time.Duration(days) * 24 * time.Hour), Agent: true,
			})
			var podOwner *runtimeevent.PodOwnerError
			if errors.As(err, &podOwner) {
				return nil, fmt.Errorf("%w: this pod belongs to workload %s: mark that workload instead", errInvalidParams, podOwner.Owner)
			}
			for _, input := range expectedInputErrors {
				if errors.Is(err, input) {
					return nil, fmt.Errorf("%w: %s", errInvalidParams, strings.TrimPrefix(input.Error(), "runtimeevent: "))
				}
			}
			if err != nil {
				return nil, fmt.Errorf("mark_runtime_event_expected: %w", err)
			}
			return runtimeevent.ExpectedResponseOf(saved), nil
		},
	})
	return h
}
