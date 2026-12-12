package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// The executor's rows in the shared insert-only audit trail: the grant, a
// refusal before Execute, the intent row before a cloud call and the result
// row after it.

// recordApproval puts the grant in the same insert-only trail as the execution
// it authorises, so "who approved what" and "who ran what" are one query.
func (s *Service) recordApproval(ctx context.Context, req ExecutionRequest, a Approval) {
	if s.audit == nil {
		return
	}
	event := s.auditEvent(ctx, AuditActionApprove, req.ConnectorID, withDecision(req, map[string]any{
		"action":     string(req.Action),
		"params":     req.Params,
		"plan":       a.Plan,
		"expires_at": a.ExpiresAt.Format(time.RFC3339),
	}))
	event.Actor = a.Approver
	if err := s.audit.RecordAudit(ctx, event); err != nil {
		log.FromContext(ctx).Error().Err(err).
			Str("actor", event.Actor).Str("connector_id", event.TargetID).
			Msg("executor: AUDIT WRITE FAILED — an approval was granted with no audit row")
	}
}

// recordRefusal writes the row for an attempt refused before Execute, which
// audits its own refusals. Like the result row it never fails the call: the
// caller is already being refused.
func (s *Service) recordRefusal(ctx context.Context, stage, connectorID string, details map[string]any, refused error) {
	if s.audit == nil {
		return
	}
	details["stage"] = stage
	details["error"] = refused.Error()
	event := s.auditEvent(ctx, AuditActionRefused, connectorID, details)
	if err := s.audit.RecordAudit(ctx, event); err != nil {
		log.FromContext(ctx).Error().Err(err).
			Str("actor", event.Actor).Str("stage", stage).Str("connector_id", connectorID).
			Msg("executor: AUDIT WRITE FAILED — a refused attempt has no audit row")
	}
}

// recordIntent writes the pre-execution row. Unlike the result row it is a
// precondition: if it cannot be written the cloud call does not happen, so a
// mutation can never exist with no trace at all.
func (s *Service) recordIntent(ctx context.Context, req ExecutionRequest, planned string, extra map[string]any) error {
	if s.audit == nil {
		return nil
	}
	details := withDecision(req, map[string]any{"action": string(req.Action), "params": req.Params, "plan": planned})
	if req.Reason != "" {
		details["reason"] = req.Reason
	}
	for k, v := range extra {
		details[k] = v
	}
	if err := s.audit.RecordAudit(ctx, s.auditEvent(ctx, AuditActionExecuteIntent, req.ConnectorID, details)); err != nil {
		log.FromContext(ctx).Error().Err(err).Str("connector_id", req.ConnectorID).
			Msg("executor: intent audit write failed — execution refused")
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

// recordAudit writes the result row for every attempt. A failed write here
// never fails the execution — the cloud mutation has already happened, and
// the intent row already records that it was about to — but it is logged at
// Error so a silently dark audit trail is visible in the logs.
func (s *Service) recordAudit(ctx context.Context, req ExecutionRequest, result ExecutionResult, execErr error, extra map[string]any) {
	if s.audit == nil {
		return
	}
	action := AuditActionExecute
	if result.DryRun {
		action = AuditActionDryRun
	}
	details := withDecision(req, map[string]any{
		"action": string(req.Action),
		"params": req.Params,
		"detail": result.Detail,
	})
	if req.Reason != "" {
		details["reason"] = req.Reason
	}
	for k, v := range extra {
		details[k] = v
	}
	switch {
	case errors.Is(execErr, ErrOutcomeUnknown):
		action = AuditActionExecuteOutcomeUnknown
		details["error"] = execErr.Error()
		delete(details, "detail")
	case execErr != nil:
		action = AuditActionExecuteFailed
		details["error"] = execErr.Error()
		delete(details, "detail")
	}
	event := s.auditEvent(ctx, action, req.ConnectorID, details)
	if err := s.audit.RecordAudit(ctx, event); err != nil {
		log.FromContext(ctx).Error().Err(err).
			Str("actor", event.Actor).Str("audit_action", event.Action).Str("connector_id", event.TargetID).
			Msg("executor: AUDIT WRITE FAILED — a cloud mutation was attempted with no audit row")
	}
}

// withDecision tags an audit row with the decision a request carries out, so
// the decision panel can read its own trail back (CHAuditRepo.DecisionAudit).
func withDecision(req ExecutionRequest, details map[string]any) map[string]any {
	if req.DecisionID != "" {
		details["decision_id"] = req.DecisionID
	}
	return details
}

// auditEvent builds a connector-targeted row attributed to the context's
// principal: the display name as Actor and the stable user id in the details.
func (s *Service) auditEvent(ctx context.Context, action, connectorID string, details map[string]any) AuditEvent {
	p := principalFromContext(ctx)
	details["actor_user_id"] = p.ID
	maps.Copy(details, auth.CredentialAuditDetails(ctx))
	encoded, err := json.Marshal(details)
	if err != nil {
		encoded = []byte(`{"error":"audit details could not be encoded"}`)
	}
	return AuditEvent{
		TS:         s.now().UTC(),
		Actor:      p.Name,
		Action:     action,
		TargetType: AuditTargetConnector,
		TargetID:   connectorID,
		Details:    string(encoded),
	}
}
