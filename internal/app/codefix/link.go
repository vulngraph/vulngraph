package codefix

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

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
// A planned path that names the whole repo covers nothing: a plan names a file
// or a directory.
func pathCovers(planned, file string) bool {
	planned = agentwork.NormalizeCodeFixPath(planned)
	file = strings.TrimPrefix(file, "/")
	return planned != "" && (file == planned || strings.HasPrefix(file, planned+"/"))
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
	u, key, err := agentCaller(ctx)
	if err != nil {
		return Link{}, fmt.Errorf("Link: %w", err)
	}
	agent := key.Principal()
	ref, err := ParsePRURL(req.PRURL)
	if err != nil {
		return Link{}, fmt.Errorf("Link: %w", err)
	}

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

	linkedBy := u.Email
	if linkedBy == "" {
		linkedBy = u.ID
	}
	return s.linkPR(ctx, linkInput{ref: ref, findingID: findingID, prop: prop, agent: agent, linkedBy: linkedBy})
}

// linkInput is a pull request found, by an agent's call or by its tag, and
// what it is claimed to be for.
type linkInput struct {
	ref       PRRef
	findingID string
	prop      *agentwork.Proposal
	agent     string
	linkedBy  string
	// tag, when set, is the tag the pull request was found by: the plan must still
	// be the one it was issued for.
	tag *Tag
}

// linkPR is every check a pull request passes before it is linked, however it
// was found: the plan's repo, branch and path, the gate and its approval, the
// state of the pull request and the bounds on links. A tag found it; it does
// not vouch for it.
func (s *Service) linkPR(ctx context.Context, in linkInput) (Link, error) {
	ref, findingID, prop, agent := in.ref, in.findingID, in.prop, in.agent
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
	if t := in.tag; t != nil && (!strings.EqualFold(t.Repo, plan.Target.Repo) || t.Path != plan.Target.Path) {
		return Link{}, refuse("where to fix it has changed since the tag was issued for %s %s", t.Repo, t.Path)
	}
	if err := s.checkApproval(ctx, plan, prop, agent); err != nil {
		return Link{}, err
	}
	if plan.DefaultBranch == "" {
		return Link{}, refuse("the repo's default branch is not known (or its inventory is stale), so which branch's review rule applies is not")
	}

	pr, err := s.readPR(ctx, plan.Target.Repo, ref.Number)
	switch {
	case errors.Is(err, ErrPullRequestNotFound):
		return Link{}, refuse("%s has no pull request #%d", plan.Target.Repo, ref.Number)
	case err != nil:
		log.FromContext(ctx).Warn().Err(err).Str("repo", plan.Target.Repo).Int("pr", ref.Number).Msg("codefix: pull request unreadable")
		return Link{}, fmt.Errorf("Link: %w: %w", ErrUnreadable, err)
	}
	outside, incomplete, err := verifyPR(pr, prWant{Number: ref.Number, Repo: plan.Target.Repo, BaseRef: plan.DefaultBranch, Path: plan.Target.Path, URL: ref.canonical()})
	if err != nil {
		return Link{}, err
	}
	if pr.Merged {
		return Link{}, refuse("the pull request is already merged: link it before it merges, so the merge is seen by the tracker and not taken from an old change")
	}
	if plan.Gate.Kind == GateVulngraphApproval {
		if err := checkOpenedAfterApproval(pr, prop); err != nil {
			return Link{}, err
		}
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
		URL: pr.HTMLURL, Gate: plan.Gate.Kind, Agent: agent, LinkedBy: in.linkedBy, OutsideFiles: outside, OutsideIncomplete: incomplete,
		BaseRef: pr.BaseRef, PRCreatedAt: pr.CreatedAt, PRAuthor: pr.Author, State: PROpen,
	}
	if prop != nil {
		l.ProposalID = prop.ID
	}
	saved, err := s.store.InsertLink(ctx, l, s.now())
	if errors.Is(err, ErrProposalUsed) {
		return Link{}, refuse("the proposal already covers another pull request: one approval, one pull request")
	}
	if err != nil {
		return Link{}, fmt.Errorf("Link: %w", err)
	}
	return saved, nil
}

// readPR reads a pull request's state and its changed files.
func (s *Service) readPR(ctx context.Context, repo string, number int) (PullRequest, error) {
	pr, err := s.prs.PullRequest(ctx, repo, number)
	if err != nil {
		return PullRequest{}, fmt.Errorf("readPR: %w", err)
	}
	files, err := s.prs.ChangedFiles(ctx, repo, number)
	if err != nil {
		return PullRequest{}, fmt.Errorf("readPR: files: %w", err)
	}
	pr.Files, pr.FilesComplete = files.Names, files.Complete
	return pr, nil
}

// checkApproval holds the gate: a plan whose review is not GitHub's needs an
// approved, unexpired code_fix proposal of this agent, for this finding, repo
// and path, whose approver still holds the authority they approved with. A
// proposal that was given is checked even where the gate would not need one.
func (s *Service) checkApproval(ctx context.Context, plan Plan, prop *agentwork.Proposal, agent string) error {
	if prop == nil {
		if plan.Gate.Kind == GateVulngraphApproval {
			return refuse("a person must approve the plan in Vulngraph first (%s): file it with propose_code_fix, then link the pull request with the proposal_id once it is approved", plan.Gate.Reason)
		}
		return nil
	}
	now := s.now()
	switch {
	case prop.Agent != agent:
		return refuse("the proposal belongs to another agent")
	case prop.EffectiveStatus(now) != agentwork.StatusApproved:
		return refuse("the code-fix proposal is %s, not approved: a person approves it on the Decisions page", prop.EffectiveStatus(now))
	case !strings.EqualFold(prop.Params[agentwork.ParamRepo], plan.Target.Repo) || agentwork.NormalizeCodeFixPath(prop.Params[agentwork.ParamPath]) != plan.Target.Path:
		return refuse("the approved plan is for %s %s, not the plan now: where to fix it has changed; propose it again", prop.Params[agentwork.ParamRepo], prop.Params[agentwork.ParamPath])
	}
	return s.checkApprover(ctx, *prop)
}

// checkApprover holds the approval to what the executor holds a stored one to:
// the approver still exists, is enabled, is still an admin, and has the
// authority they approved with. A person whose rights were taken away has not
// approved anything that still counts.
func (s *Service) checkApprover(ctx context.Context, prop agentwork.Proposal) error {
	if prop.DecidedByUserID == "" || prop.ApproverAuthority <= 0 {
		return refuse("the approval does not name its approver and their authority")
	}
	if s.approvers == nil {
		return refuse("approver lookup is not configured, so the approval cannot be checked")
	}
	u, err := s.approvers.GetUserByID(ctx, prop.DecidedByUserID)
	switch {
	case err != nil:
		return refuse("the approving admin cannot be found")
	case u.DisabledAt != nil:
		return refuse("the approving admin's account is disabled")
	case u.Role != auth.RoleAdmin:
		return refuse("the approving user is no longer an admin")
	case u.AuthorityVersion != prop.ApproverAuthority:
		return refuse("the approving admin's authority changed since they approved: ask for a new approval")
	}
	return nil
}

// checkOpenedAfterApproval holds a pull request linked under an approval to
// being the one the approval was for: opened after the person decided.
// Otherwise an approval could cover a pull request that already existed.
func checkOpenedAfterApproval(pr PullRequest, prop *agentwork.Proposal) error {
	switch {
	case prop == nil || prop.DecidedAt.IsZero():
		return refuse("when the proposal was approved is not recorded")
	case pr.CreatedAt.IsZero():
		return refuse("when the pull request was opened is not known")
	case pr.CreatedAt.Before(prop.DecidedAt):
		return refuse("the pull request was opened before the plan was approved: open it after the approval")
	}
	return nil
}

// prWant is what a pull request must be to count: the one that was linked, in
// the plan's repo, on the branch whose rule applies, changing the planned path.
type prWant struct {
	Number  int
	Repo    string
	BaseRef string
	Path    string
	// URL is the pull request's own address.
	URL string
}

// verifyPR checks what GitHub reported against what was wanted, and returns how
// many changed files lie outside the planned path, and whether that count is
// only a lower bound because not every file was read.
func verifyPR(pr PullRequest, w prWant) (int, bool, error) {
	switch {
	case pr.Number != w.Number || !strings.EqualFold(pr.Repo, w.Repo):
		return 0, false, refuse("GitHub reports pull request #%d in %s, not #%d in %s", pr.Number, pr.Repo, w.Number, w.Repo)
	case !strings.EqualFold(pr.HTMLURL, w.URL) && !strings.EqualFold(strings.TrimSuffix(pr.HTMLURL, "/"), w.URL):
		return 0, false, refuse("the URL is not the pull request's own address on the collected GitHub host")
	case pr.BaseRef != w.BaseRef:
		return 0, false, refuse("the pull request targets %q, not the default branch %q whose review rule applies", pr.BaseRef, w.BaseRef)
	case pr.State == "closed" && !pr.Merged:
		return 0, false, refuse("the pull request is closed and was not merged")
	}
	covered, outside := 0, 0
	for _, f := range pr.Files {
		if pathCovers(w.Path, f) {
			covered++
		} else {
			outside++
		}
	}
	switch {
	case covered > 0:
		return outside, !pr.FilesComplete, nil
	case !pr.FilesComplete:
		return 0, false, refuse("the pull request changes more files than Vulngraph reads (%d), and none of them is under %s", len(pr.Files), w.Path)
	}
	return 0, false, refuse("the pull request does not change %s: it changes %d other file(s)", w.Path, outside)
}
