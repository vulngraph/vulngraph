package executor

import (
	"context"
	"fmt"
	"strings"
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
// the grant is spent once, and the intent row is written first. On top of
// those, the approver must have been old enough when they approved, a
// destructive change's approval counts for at most DestructiveApprovalTTL,
// and no other executor run may have touched the resource since the plan was
// proposed: an approval of ec2_start must not undo a containment someone ran
// after it was proposed. That last check runs again once this run's intent row
// is written, so a run that started meanwhile is seen too.

// DestructiveApprovalTTL is the longest a stored approval of a destructive
// change counts, whatever expiry it was stored with.
const DestructiveApprovalTTL = time.Hour

// StoredApproval is a person's recorded approval of one plan.
type StoredApproval struct {
	ApproverID       string
	AuthorityVersion int64
	// PlanHash is PlanFingerprint of the plan text the approver read.
	PlanHash string
	// PlannedAt is when the plan they read was proposed; a run on its resource
	// since then voids the approval.
	PlannedAt time.Time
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

// RunHistory reads the executor's own intent rows. *CHAuditRepo implements it.
type RunHistory interface {
	// ResourceRunSince reports whether any execution, on any connector, touched
	// the resource (resourceKey) at or after since, leaving out the run tagged
	// exceptRunID ("" leaves out none).
	ResourceRunSince(ctx context.Context, resource string, since time.Time, exceptRunID string) (bool, error)
}

// WithRunHistory wires the run lookup ExecuteApproved needs. Without it every
// stored approval is refused.
func (s *Service) WithRunHistory(h RunHistory) *Service {
	s.runs = h
	return s
}

// PlanFingerprint is the hash a stored approval binds to: of the PlanPreview
// text, for a caller that stores an approval of it and must later show it is
// the same plan.
func PlanFingerprint(plan string) string { return hashPlan(plan) }

// resourceRef names what an action changes, the same for every action on it
// (ec2_stop and ec2_start name one instance), so a run of any of them is seen
// by an approval of another.
type resourceRef struct {
	kind   string
	params []string
}

var resourceOf = map[Action]resourceRef{
	ActionSGRuleRemove:       {"aws-security-group", []string{ParamRegion, ParamGroupID}},
	ActionIAMKeyDisable:      {"aws-iam-access-key", []string{ParamUsername, ParamKeyID}},
	ActionEC2Stop:            {"aws-ec2-instance", []string{ParamRegion, ParamInstanceID}},
	ActionEC2Start:           {"aws-ec2-instance", []string{ParamRegion, ParamInstanceID}},
	ActionS3BlockPublic:      {"aws-s3-bucket", []string{ParamBucketName}},
	ActionGCPSAKeyDisable:    {"gcp-sa-key", []string{ParamKeyName}},
	ActionGCPFirewallRemove:  {"gcp-firewall-rule", []string{ParamProject, ParamFirewallRule}},
	ActionAzureNSGRuleRemove: {"azure-nsg", []string{ParamSubscriptionID, ParamResourceGroup, ParamNSGName}},
}

// resourceKey is the resource a resolved action changes, as intent rows
// record it. An action with no entry gets its own name, so it still never
// matches another action's resource by accident.
func resourceKey(action Action, p map[string]string) string {
	ref, ok := resourceOf[action]
	if !ok {
		return "action:" + string(action)
	}
	vals := make([]string, 0, len(ref.params))
	for _, k := range ref.params {
		vals = append(vals, p[k])
	}
	return ref.kind + ":" + strings.Join(vals, "/")
}

// previewPlan is the plan text with the account the change runs in, so the
// person approving reads it and the stored approval's hash binds it: a
// connector repointed at another account between approval and execution no
// longer matches.
func previewPlan(c connector.Connector, planned string) string {
	account := executionAccount(c)
	if account == "" {
		return planned
	}
	label := map[connector.Type]string{connector.TypeAWS: "AWS account", connector.TypeGCP: "GCP project", connector.TypeAzure: "Azure subscription"}[c.Type]
	return planned + " [in " + label + " " + account + "]"
}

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
	plan := previewPlan(c, spec.describe(c, p))
	return PlanPreview{Plan: plan, PlanHash: hashPlan(plan), Destructive: spec.destructive(p), Params: p, Account: executionAccount(c)}, nil
}

// ExecuteApproved runs req on the strength of a stored approval. The request
// must not carry a token of its own and must not be a dry run (a dry run needs
// no approval; call Execute). Returns ErrApprovalInvalid when the approval is
// expired, was for a different plan, or its approver can no longer approve,
// and whatever Execute returns otherwise.
func (s *Service) ExecuteApproved(ctx context.Context, req ExecutionRequest, a StoredApproval) (ExecutionResult, error) {
	grant, resource, err := s.grantFromApproval(ctx, req, a)
	if err != nil {
		s.recordRefusal(ctx, "execute_approved", req.ConnectorID,
			withDecision(req, map[string]any{"action": string(req.Action), "params": req.Params, "approver_user_id": a.ApproverID}), err)
		return ExecutionResult{}, err
	}
	req.ApprovalToken = grant
	req.RequireGrant = true
	since := approvalSince(a)
	return s.executeChecked(ctx, req, func(ctx context.Context, runID string) error {
		touched, err := s.runs.ResourceRunSince(ctx, resource, since, runID)
		if err != nil {
			return fmt.Errorf("%w: cannot tell whether another change touched %s since the proposal: %w", ErrAuditUnavailable, resource, err)
		}
		if touched {
			return fmt.Errorf("%w: another change on %s started while this one was starting; ask for a new approval", ErrApprovalInvalid, resource)
		}
		return nil
	})
}

// approvalSince is the earlier of when the plan was proposed and when it was
// approved: a run on the resource after it voids the approval.
func approvalSince(a StoredApproval) time.Time {
	if a.PlannedAt.Before(a.ApprovedAt) {
		return a.PlannedAt
	}
	return a.ApprovedAt
}

// grantFromApproval checks a stored approval and mints its grant, returning
// the grant and the resource the change touches.
func (s *Service) grantFromApproval(ctx context.Context, req ExecutionRequest, a StoredApproval) (string, string, error) {
	switch {
	case req.DryRun:
		return "", "", fmt.Errorf("%w: a dry run needs no approval", ErrApprovalNotRequired)
	case req.ApprovalToken != "":
		return "", "", fmt.Errorf("%w: a stored approval replaces the token, it is not added to one", ErrApprovalInvalid)
	case s.approver == nil:
		return "", "", fmt.Errorf("%w: no approval seam is configured", ErrApprovalRequired)
	case s.principals == nil:
		return "", "", fmt.Errorf("%w: approver lookup is not configured, so a stored approval cannot be checked", ErrApprovalRequired)
	case s.runs == nil:
		return "", "", fmt.Errorf("%w: run history is not configured, so a stored approval cannot be checked", ErrApprovalRequired)
	case a.ApproverID == "" || a.AuthorityVersion <= 0 || a.PlanHash == "" || a.ApprovedAt.IsZero() || a.PlannedAt.IsZero():
		return "", "", fmt.Errorf("%w: the approval does not name its approver, authority, plan and times", ErrApprovalInvalid)
	}
	now := s.now().UTC()
	if !now.Before(a.ExpiresAt) {
		return "", "", fmt.Errorf("%w: the approval expired at %s; ask for a new one", ErrApprovalInvalid, a.ExpiresAt.Format(time.RFC3339))
	}
	c, err := s.connectors.Get(ctx, req.ConnectorID)
	if err != nil {
		return "", "", fmt.Errorf("ExecuteApproved: load connector: %w", err)
	}
	spec, ok := specs[req.Action]
	if !ok || c.Type != spec.connectorType {
		return "", "", fmt.Errorf("%w: %s cannot run on connector %s", ErrCapabilityMissing, req.Action, c.ID)
	}
	resolved, err := spec.resolve(c, req.Params)
	if err != nil {
		return "", "", err
	}
	planned := spec.describe(c, resolved)
	if shown := previewPlan(c, planned); hashPlan(shown) != a.PlanHash {
		return "", "", fmt.Errorf("%w: the change no longer matches the plan that was approved: %s", ErrApprovalInvalid, shown)
	}
	if spec.destructive(resolved) && now.Sub(a.ApprovedAt) > DestructiveApprovalTTL {
		return "", "", fmt.Errorf("%w: an approval of a destructive change counts for %s, and this one was given at %s; ask for a new one",
			ErrApprovalInvalid, DestructiveApprovalTTL, a.ApprovedAt.UTC().Format(time.RFC3339))
	}
	resource := resourceKey(req.Action, resolved)
	touched, err := s.runs.ResourceRunSince(ctx, resource, approvalSince(a), "")
	if err != nil {
		return "", "", fmt.Errorf("%w: cannot tell whether another change touched %s since the proposal: %w", ErrAuditUnavailable, resource, err)
	}
	if touched {
		return "", "", fmt.Errorf("%w: another change ran on %s after this was proposed; ask for a new approval", ErrApprovalInvalid, resource)
	}
	u, err := s.principals.GetUserByID(ctx, a.ApproverID)
	if err != nil {
		return "", "", fmt.Errorf("%w: the approving admin cannot be found: %w", ErrApprovalInvalid, err)
	}
	switch {
	case u.DisabledAt != nil:
		return "", "", fmt.Errorf("%w: the approving admin's account is disabled", ErrApprovalInvalid)
	case u.Role != auth.RoleAdmin:
		return "", "", fmt.Errorf("%w: the approving user is no longer an admin", ErrApprovalInvalid)
	case u.AuthorityVersion != a.AuthorityVersion:
		return "", "", fmt.Errorf("%w: the approving admin's authority changed since they approved", ErrApprovalInvalid)
	}
	approver := Principal{ID: u.ID, Name: u.Email, CreatedAt: u.CreatedAt, AdminSince: u.AdminSince, AuthorityVersion: u.AuthorityVersion}
	if err := s.checkAccountAgeAt(approver, "approving", a.ApprovedAt); err != nil {
		return "", "", fmt.Errorf("%w, as of the approval at %s", err, a.ApprovedAt.UTC().Format(time.RFC3339))
	}
	if err := s.checkAccountAge(approver, "approving"); err != nil {
		return "", "", err
	}
	approval, err := s.approver.Mint(c.ID, req.Action, planned, approver)
	if err != nil {
		return "", "", fmt.Errorf("ExecuteApproved: %w", err)
	}
	return approval.Token, resource, nil
}

// CheckApprover refuses an admin who could not approve a two-person action
// now: unknown or too short an admin tenure. agentwork checks it when a person
// approves a proposal, so an approval that could never count is not stored.
func (s *Service) CheckApprover(u auth.User) error {
	return s.checkAccountAge(Principal{ID: u.ID, Name: u.Email, CreatedAt: u.CreatedAt, AdminSince: u.AdminSince, AuthorityVersion: u.AuthorityVersion}, "approving")
}
