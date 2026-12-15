package codefix

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// Tag limits (ADR 108).
const (
	// TagTTL is how long a tag waits for its pull request.
	TagTTL = 14 * 24 * time.Hour
	// MaxTagsPerFinding bounds the tags outstanding for one finding.
	MaxTagsPerFinding = 5
	// LinkTool is the MCP tool a credential must be allowed for its tags to link.
	LinkTool = "link_pull_request"
	// TrailerKey starts the trailer line a tagged pull request body carries.
	TrailerKey = "Vulngraph-Fix:"

	tokenBytes  = 20 // 160 bits
	branchToken = 10 // characters of the token a branch name carries
	maxSlug     = 40
)

// Tag is how an admin agent marks its work, so Vulngraph recognises the pull
// request without a manual link. It is bound to the finding, repo and path of
// the plan it was issued for, and to the proposal when the plan needed one. It
// names a pull request to look at, never one to trust: a pull request found by
// its tag passes every check link_pull_request makes.
type Tag struct {
	ID    string
	Token string
	// Branch is the suggested head branch, vulngraph/fix-<check>-<token prefix>.
	Branch     string
	FindingID  string
	Repo       string
	Path       string
	ProposalID string
	// Agent is the credential it was issued to; IssuedBy the admin behind it and
	// their authority then.
	Agent           string
	IssuedBy        string
	IssuerAuthority int64
	CreatedAt       time.Time
	ExpiresAt       time.Time
}

// Trailer is the line the agent puts in its pull request body, and nowhere else:
// a pushed commit message would show the token before the pull request exists.
func (t Tag) Trailer() string { return TrailerKey + " " + t.Token }

var tokenEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

func newToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("newToken: %w", err)
	}
	return strings.ToLower(tokenEnc.EncodeToString(b)), nil
}

// branchFor names the branch a tag suggests: the check, then a prefix of the
// token, so the branch alone finds its tag and says what it is for.
func branchFor(checkID, token string) string {
	return "vulngraph/fix-" + slug(checkID) + "-" + token[:branchToken]
}

// slug is a check id as a git branch segment: lower-case letters, digits and
// single dashes, at most maxSlug long.
func slug(s string) string {
	var b strings.Builder
	dash := true
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash:
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= maxSlug {
			break
		}
	}
	if out := strings.Trim(b.String(), "-"); out != "" {
		return out
	}
	return "finding"
}

// agentCaller is the caller of a tool that acts for an admin's agent credential,
// or ErrForbidden.
func agentCaller(ctx context.Context) (auth.User, auth.APIKeyRecord, error) {
	u, ok := auth.UserFromContext(ctx)
	key, isKey := auth.APIKeyFromContext(ctx)
	if !ok || !isKey || u.ID == "" || u.Role != auth.RoleAdmin || auth.BypassFromContext(ctx) {
		return auth.User{}, auth.APIKeyRecord{}, fmt.Errorf("%w: only an admin agent's credential is given a tag or links a pull request", ErrForbidden)
	}
	return u, key, nil
}

// Tag issues, or returns again, the tag for a finding's plan. Where the plan
// needs a person's approval, the tag is issued for the code_fix proposal that
// asks for it (proposalID), not before. Admin agents only. A tag outlives
// nothing it was bound to: where the fix goes changing, the proposal being
// withdrawn or the admin losing their rights each leave it unused.
func (s *Service) Tag(ctx context.Context, findingID, proposalID string) (Tag, error) {
	u, key, err := agentCaller(ctx)
	if err != nil {
		return Tag{}, fmt.Errorf("Tag: %w", err)
	}
	if !key.Limits.AllowsTool(LinkTool) {
		// A tag is a way to link: a credential not allowed that tool is not given one.
		return Tag{}, fmt.Errorf("Tag: %w: this credential may not call %s", ErrForbidden, LinkTool)
	}
	agent := key.Principal()
	plan, err := s.Plan(ctx, Subject{FindingID: findingID})
	if err != nil {
		return Tag{}, fmt.Errorf("Tag: %w", err)
	}
	switch {
	case plan.Abstain:
		return Tag{}, refuse("there is no established plan for this finding now: %s", plan.Reason)
	case plan.DefaultBranch == "":
		return Tag{}, refuse("the repo's default branch is not known (or its inventory is stale), so a pull request there would not be linked")
	case proposalID == "" && plan.Gate.Kind == GateVulngraphApproval:
		return Tag{}, refuse("a person must approve the plan first: file propose_code_fix, whose answer carries the tag")
	case u.AuthorityVersion <= 0:
		return Tag{}, refuse("your admin authority is not recorded")
	}
	if proposalID != "" {
		if err := s.checkTaggable(ctx, plan, proposalID, agent); err != nil {
			return Tag{}, err
		}
	}
	now := s.now()
	if t, ok, err := s.store.ActiveTag(ctx, findingID, plan.Target.Repo, plan.Target.Path, agent, proposalID, now); err != nil {
		return Tag{}, fmt.Errorf("Tag: %w", err)
	} else if ok {
		return t, nil
	}
	n, err := s.store.CountActiveTags(ctx, findingID, now)
	if err != nil {
		return Tag{}, fmt.Errorf("Tag: %w", err)
	}
	if n >= MaxTagsPerFinding {
		return Tag{}, fmt.Errorf("Tag: %w: at most %d tags wait for a pull request on one finding", ErrTooMany, MaxTagsPerFinding)
	}
	token, err := newToken()
	if err != nil {
		return Tag{}, fmt.Errorf("Tag: %w", err)
	}
	t := Tag{
		Token: token, Branch: branchFor(plan.CheckID, token), FindingID: findingID, Repo: plan.Target.Repo, Path: plan.Target.Path,
		ProposalID: proposalID, Agent: agent, IssuedBy: u.ID, IssuerAuthority: u.AuthorityVersion, CreatedAt: now, ExpiresAt: now.Add(TagTTL),
	}
	saved, err := s.store.InsertTag(ctx, t)
	if err != nil {
		return Tag{}, fmt.Errorf("Tag: %w", err)
	}
	return saved, nil
}

// checkTaggable holds a tag for a proposal to the proposal being this agent's
// live code fix for this plan.
func (s *Service) checkTaggable(ctx context.Context, plan Plan, proposalID, agent string) error {
	p, err := s.proposals.Get(ctx, proposalID)
	if err != nil {
		return fmt.Errorf("Tag: proposal: %w", ErrNotFound)
	}
	switch {
	case p.Kind != agentwork.ProposalCodeFix:
		return refuse("proposal %s is not a code-fix proposal", proposalID)
	case p.Agent != agent:
		return refuse("the proposal belongs to another agent")
	case p.FindingID != plan.FindingID:
		return refuse("the proposal is for another finding")
	case p.Status != agentwork.StatusPending && p.EffectiveStatus(s.now()) != agentwork.StatusApproved:
		return refuse("the code-fix proposal is %s: a tag is issued for a live one", p.EffectiveStatus(s.now()))
	case !strings.EqualFold(p.Params[agentwork.ParamRepo], plan.Target.Repo) || agentwork.NormalizeCodeFixPath(p.Params[agentwork.ParamPath]) != plan.Target.Path:
		return refuse("the proposal is for %s %s, not the plan now", p.Params[agentwork.ParamRepo], p.Params[agentwork.ParamPath])
	}
	return nil
}
