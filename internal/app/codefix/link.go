package codefix

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const maxURLLen = 512

var (
	prPathRE    = regexp.MustCompile(`^/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/pull/([0-9]{1,9})/?$`)
	errBadPRURL = fmt.Errorf("%w: pr_url must be https://<github host>/<owner>/<repo>/pull/<number>", ErrInvalid)
)

// PRRef is a pull request URL taken apart.
type PRRef struct {
	Host, Owner, Name string
	Number            int
}

// FullName is owner/name.
func (r PRRef) FullName() string { return r.Owner + "/" + r.Name }

// ParsePRURL accepts only https://<host>/<owner>/<repo>/pull/<number>: no user
// info, port, query, fragment or extra path, so a lookalike URL is never read
// as a pull request. The host is not checked here: the pull request that
// GitHub reports is compared with the URL (Link).
func ParsePRURL(raw string) (PRRef, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxURLLen {
		return PRRef{}, errBadPRURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return PRRef{}, errBadPRURL
	}
	m := prPathRE.FindStringSubmatch(u.EscapedPath())
	if m == nil {
		return PRRef{}, errBadPRURL
	}
	n, err := strconv.Atoi(m[3])
	if err != nil || n < 1 || strings.Trim(m[1], ".") == "" || strings.Trim(m[2], ".") == "" {
		return PRRef{}, errBadPRURL
	}
	return PRRef{Host: strings.ToLower(u.Hostname()), Owner: m[1], Name: m[2], Number: n}, nil
}

// canonical is the URL a pull request is compared by.
func (r PRRef) canonical() string {
	return fmt.Sprintf("https://%s/%s/%s/pull/%d", r.Host, strings.ToLower(r.Owner), strings.ToLower(r.Name), r.Number)
}

// LinkRequest names a pull request and what it is for: a finding, or the
// code_fix proposal a person approved for one.
type LinkRequest struct {
	PRURL      string
	FindingID  string
	ProposalID string
}

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrRefused}, args...)...)
}

// pathCovers reports whether a changed file is the planned path or under it.
func pathCovers(planned, file string) bool {
	planned = strings.Trim(strings.TrimPrefix(planned, "./"), "/")
	file = strings.TrimPrefix(file, "/")
	return planned == "" || file == planned || strings.HasPrefix(file, planned+"/")
}

// Link records a pull request an agent opened, after reading it through
// Vulngraph's own App: the pull request must exist in a repo Vulngraph
// collects, in the plan's repo, on that repo's default branch (the branch whose
// rule the gate read), and change the planned path. Under the
// vulngraph_approval gate an approved, unexpired code_fix proposal of the same
// agent for this repo and path must exist. A mismatch is refused with its
// reason and nothing is stored. Admin agents only; never an account-limited
// credential.
func (s *Service) Link(ctx context.Context, req LinkRequest) (Link, error) {
	u, ok := auth.UserFromContext(ctx)
	key, isKey := auth.APIKeyFromContext(ctx)
	if !ok || !isKey || u.ID == "" || u.Role != auth.RoleAdmin || auth.BypassFromContext(ctx) {
		return Link{}, fmt.Errorf("Link: %w: only an admin agent's credential links a pull request", ErrForbidden)
	}
	ref, err := ParsePRURL(req.PRURL)
	if err != nil {
		return Link{}, fmt.Errorf("Link: %w", err)
	}
	agent := key.Principal()

	var prop *agentwork.Proposal
	findingID := req.FindingID
	if req.ProposalID != "" {
		p, err := s.proposals.Get(ctx, req.ProposalID)
		if err != nil {
			return Link{}, fmt.Errorf("Link: proposal: %w", ErrNotFound)
		}
		if p.Kind != agentwork.ProposalCodeFix {
			return Link{}, refuse("proposal %s is not a code-fix proposal", req.ProposalID)
		}
		if findingID != "" && findingID != p.FindingID {
			return Link{}, refuse("the proposal is for another finding")
		}
		findingID, prop = p.FindingID, &p
	}
	if findingID == "" {
		return Link{}, fmt.Errorf("Link: %w: a finding_id, or a proposal_id for a finding, is required", ErrInvalid)
	}

	plan, err := s.Plan(ctx, Subject{FindingID: findingID})
	if err != nil {
		return Link{}, fmt.Errorf("Link: %w", err)
	}
	if plan.Abstain {
		return Link{}, refuse("there is no established plan for this finding now: %s", plan.Reason)
	}
	if !strings.EqualFold(ref.FullName(), plan.Target.Repo) {
		return Link{}, refuse("the pull request is in %s, the plan's repo is %s", ref.FullName(), plan.Target.Repo)
	}
	if err := checkApproval(plan, prop, agent, s.now()); err != nil {
		return Link{}, err
	}
	if plan.DefaultBranch == "" {
		return Link{}, refuse("the repo's default branch is not known, so which branch's review rule applies is not")
	}

	pr, err := s.prs.PullRequest(ctx, plan.Target.Repo, ref.Number)
	switch {
	case errors.Is(err, ErrPullRequestNotFound):
		return Link{}, refuse("%s has no pull request #%d", plan.Target.Repo, ref.Number)
	case err != nil:
		log.FromContext(ctx).Warn().Err(err).Str("repo", plan.Target.Repo).Int("pr", ref.Number).Msg("codefix: pull request unreadable")
		return Link{}, fmt.Errorf("Link: %w: %w", ErrUnreadable, err)
	}
	outside, err := verifyPR(pr, ref, plan)
	if err != nil {
		return Link{}, err
	}
	n, err := s.store.CountLinks(ctx, findingID)
	if err != nil {
		return Link{}, fmt.Errorf("Link: %w", err)
	}
	if n >= MaxLinksPerFinding {
		return Link{}, fmt.Errorf("Link: %w: at most %d pull requests are linked to one finding", ErrTooMany, MaxLinksPerFinding)
	}
	l := Link{
		FindingID: findingID, AssetID: plan.AssetID, Repo: plan.Target.Repo, Path: plan.Target.Path, Number: pr.Number,
		URL: pr.HTMLURL, Gate: plan.Gate.Kind, Agent: agent, LinkedBy: u.Email, OutsideFiles: outside, State: PROpen,
	}
	if l.LinkedBy == "" {
		l.LinkedBy = u.ID
	}
	if prop != nil {
		l.ProposalID = prop.ID
	}
	if pr.Merged {
		l.State, l.MergeCommit, l.MergedAt = PRMerged, pr.MergeCommit, pr.MergedAt
	}
	saved, err := s.store.InsertLink(ctx, l, s.now())
	if err != nil {
		return Link{}, fmt.Errorf("Link: %w", err)
	}
	return saved, nil
}

// checkApproval holds the gate: a plan whose review is not GitHub's needs an
// approved, unexpired code_fix proposal of this agent, for this finding, repo
// and path. A proposal that was given is checked even where the gate would not
// need one.
func checkApproval(plan Plan, prop *agentwork.Proposal, agent string, now time.Time) error {
	if prop == nil {
		if plan.Gate.Kind == GateVulngraphApproval {
			return refuse("a person must approve the plan in Vulngraph first (%s): file it with propose_code_fix, then link the pull request with the proposal_id once it is approved", plan.Gate.Reason)
		}
		return nil
	}
	switch {
	case prop.Agent != agent:
		return refuse("the proposal belongs to another agent")
	case prop.EffectiveStatus(now) != agentwork.StatusApproved:
		return refuse("the code-fix proposal is %s, not approved: a person approves it on the Decisions page", prop.EffectiveStatus(now))
	case !strings.EqualFold(prop.Params[agentwork.ParamRepo], plan.Target.Repo) || prop.Params[agentwork.ParamPath] != plan.Target.Path:
		return refuse("the approved plan is for %s %s, not the plan now: where to fix it has changed; propose it again", prop.Params[agentwork.ParamRepo], prop.Params[agentwork.ParamPath])
	}
	return nil
}

// verifyPR checks what GitHub reported against the URL and the plan, and
// returns how many changed files lie outside the planned path.
func verifyPR(pr PullRequest, ref PRRef, plan Plan) (int, error) {
	switch {
	case pr.Number != ref.Number || !strings.EqualFold(pr.Repo, plan.Target.Repo):
		return 0, refuse("GitHub reports pull request #%d in %s, not #%d in %s", pr.Number, pr.Repo, ref.Number, plan.Target.Repo)
	case !strings.EqualFold(pr.HTMLURL, ref.canonical()) && !strings.EqualFold(strings.TrimSuffix(pr.HTMLURL, "/"), ref.canonical()):
		return 0, refuse("the URL is not the pull request's own address on the collected GitHub host")
	case pr.BaseRef != plan.DefaultBranch:
		return 0, refuse("the pull request targets %q, not the default branch %q whose review rule applies", pr.BaseRef, plan.DefaultBranch)
	case pr.State == "closed" && !pr.Merged:
		return 0, refuse("the pull request is closed and was not merged")
	}
	covered, outside := 0, 0
	for _, f := range pr.Files {
		if pathCovers(plan.Target.Path, f) {
			covered++
		} else {
			outside++
		}
	}
	switch {
	case covered > 0:
		return outside, nil
	case !pr.FilesComplete:
		return 0, refuse("the pull request changes more files than Vulngraph reads (%d), and none of them is under %s", len(pr.Files), plan.Target.Path)
	}
	return 0, refuse("the pull request does not change %s: it changes %d other file(s)", plan.Target.Path, outside)
}
