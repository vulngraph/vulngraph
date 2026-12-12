package executor

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// An agent's proposal is approved by a person in the queue and carried out
// later by the agent (ADR 104). The approval is a stored record of the
// approving admin, the plan they read and their authority at the time; it is
// not a token, because a token would have to sit at rest until the agent picked
// it up and would outlive ApprovalTTL. ExecuteApproved turns the record into a
// fresh grant for that admin and runs the change through Execute, so every
// check a grant gets still applies: the approver differs from the agent's
// owner, the approver's authority is current, both accounts are old enough,
// the grant is spent once, and the intent row is written first.

// StoredApproval is a person's recorded approval of one plan.
type StoredApproval struct {
	ApproverID       string
	AuthorityVersion int64
	// PlanHash is PlanFingerprint of the plan text the approver read.
	PlanHash string
	// ApprovedAt is when they approved it; ExpiresAt when it stops counting.
	ApprovedAt time.Time
	ExpiresAt  time.Time
}

// PrincipalLookup loads a user's current standing for the two-person check.
// auth's user repository implements it.
type PrincipalLookup interface {
	// GetUserByID returns the user, or an error when they no longer exist.
	GetUserByID(ctx context.Context, id string) (auth.User, error)
}

// WithPrincipals wires the user lookup ExecuteApproved needs. Without it every
// stored approval is refused.
func (s *Service) WithPrincipals(p PrincipalLookup) *Service {
	s.principals = p
	return s
}

// PlanFingerprint is the hash a grant binds to, for a caller that stores an
// approval of plan text and must later show it is the same plan.
func PlanFingerprint(plan string) string { return hashPlan(plan) }

// PlanPreview is what a proposed action would change, resolved against the
// connector it would run on.
type PlanPreview struct {
	Plan        string
	PlanHash    string
	Destructive bool
	// Params are the resolved params: what an approval and an execution use.
	Params map[string]string
	// Account is the cloud account the change runs in (the AWS account of the
	// execution role, the GCP project, the Azure subscription); empty when the
	// connector does not say.
	Account string
}

// DescribePlan resolves an action against its connector the way Execute will,
// without contacting any cloud API, and refuses one that could not run there:
// an unknown action, the wrong connector type, a read-only connector, or one
// with no execution principal.
func (s *Service) DescribePlan(ctx context.Context, connectorID string, action Action, params map[string]string) (PlanPreview, error) {
	c, err := s.connectors.Get(ctx, connectorID)
	if err != nil {
		return PlanPreview{}, fmt.Errorf("DescribePlan: load connector: %w", err)
	}
	if c.Mode != connector.ModeReadWrite {
		return PlanPreview{}, fmt.Errorf("%w: connector %s is %s", ErrCapabilityMissing, c.ID, c.Mode)
	}
	if missing := missingExecutionPrincipal(c); missing != "" {
		return PlanPreview{}, fmt.Errorf("%w: connector %s has no %s", ErrNoExecutionRole, c.ID, missing)
	}
	spec, ok := specs[action]
	if !ok {
		return PlanPreview{}, fmt.Errorf("%w: unknown action %q", ErrCapabilityMissing, action)
	}
	if c.Type != spec.connectorType {
		return PlanPreview{}, fmt.Errorf("%w: %s requires a %s connector, got %s", ErrCapabilityMissing, action, spec.connectorType, c.Type)
	}
	p, err := spec.resolve(c, params)
	if err != nil {
		return PlanPreview{}, err
	}
	plan := spec.describe(c, p)
	return PlanPreview{Plan: plan, PlanHash: hashPlan(plan), Destructive: spec.destructive(p), Params: p, Account: executionAccount(c)}, nil
}

// ExecuteApproved runs req on the strength of a stored approval. The request
// must not carry a token of its own and must not be a dry run (a dry run needs
// no approval; call Execute). Returns ErrApprovalInvalid when the approval is
// expired, was for a different plan, or its approver can no longer approve,
// and whatever Execute returns otherwise.
func (s *Service) ExecuteApproved(ctx context.Context, req ExecutionRequest, a StoredApproval) (ExecutionResult, error) {
	grant, err := s.grantFromApproval(ctx, req, a)
	if err != nil {
		s.recordRefusal(ctx, "execute_approved", req.ConnectorID,
			withDecision(req, map[string]any{"action": string(req.Action), "params": req.Params, "approver_user_id": a.ApproverID}), err)
		return ExecutionResult{}, err
	}
	req.ApprovalToken = grant
	req.RequireGrant = true
	return s.Execute(ctx, req)
}

func (s *Service) grantFromApproval(ctx context.Context, req ExecutionRequest, a StoredApproval) (string, error) {
	switch {
	case req.DryRun:
		return "", fmt.Errorf("%w: a dry run needs no approval", ErrApprovalNotRequired)
	case req.ApprovalToken != "":
		return "", fmt.Errorf("%w: a stored approval replaces the token, it is not added to one", ErrApprovalInvalid)
	case s.approver == nil:
		return "", fmt.Errorf("%w: no approval seam is configured", ErrApprovalRequired)
	case s.principals == nil:
		return "", fmt.Errorf("%w: approver lookup is not configured, so a stored approval cannot be checked", ErrApprovalRequired)
	case a.ApproverID == "" || a.AuthorityVersion <= 0 || a.PlanHash == "":
		return "", fmt.Errorf("%w: the approval does not name its approver, authority and plan", ErrApprovalInvalid)
	}
	now := s.now().UTC()
	if !now.Before(a.ExpiresAt) {
		return "", fmt.Errorf("%w: the approval expired at %s; ask for a new one", ErrApprovalInvalid, a.ExpiresAt.Format(time.RFC3339))
	}
	c, err := s.connectors.Get(ctx, req.ConnectorID)
	if err != nil {
		return "", fmt.Errorf("ExecuteApproved: load connector: %w", err)
	}
	planned, _, err := Plan(c, req.Action, req.Params)
	if err != nil {
		return "", err
	}
	if hashPlan(planned) != a.PlanHash {
		return "", fmt.Errorf("%w: the change no longer matches the plan that was approved: %s", ErrApprovalInvalid, planned)
	}
	u, err := s.principals.GetUserByID(ctx, a.ApproverID)
	if err != nil {
		return "", fmt.Errorf("%w: the approving admin cannot be found: %w", ErrApprovalInvalid, err)
	}
	switch {
	case u.DisabledAt != nil:
		return "", fmt.Errorf("%w: the approving admin's account is disabled", ErrApprovalInvalid)
	case u.Role != auth.RoleAdmin:
		return "", fmt.Errorf("%w: the approving user is no longer an admin", ErrApprovalInvalid)
	case u.AuthorityVersion != a.AuthorityVersion:
		return "", fmt.Errorf("%w: the approving admin's authority changed since they approved", ErrApprovalInvalid)
	}
	approver := Principal{ID: u.ID, Name: u.Email, CreatedAt: u.CreatedAt, AdminSince: u.AdminSince, AuthorityVersion: u.AuthorityVersion}
	if err := s.checkAccountAge(approver, "approving"); err != nil {
		return "", err
	}
	approval, err := s.approver.Mint(c.ID, req.Action, planned, approver)
	if err != nil {
		return "", fmt.Errorf("ExecuteApproved: %w", err)
	}
	return approval.Token, nil
}
