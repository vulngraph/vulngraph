package agentwork

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// Params a code_fix proposal stores. The repo, path and reviewers are the
// plan's; the summary and patch summary are the agent's.
const (
	ParamRepo         = "repo"
	ParamPath         = "path"
	ParamReviewers    = "reviewers"
	ParamSummary      = "summary"
	ParamPatchSummary = "patch_summary"
)

var repoNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)

// ProposeCodeFix stores an agent's plan to open a pull request, for a person
// to decide. Admin agents only, and never an account-limited credential: a
// repo belongs to no account, and its name would say where the estate keeps
// code. Approving it runs nothing in Vulngraph (ADR 107): it only lets the
// agent open the pull request and link it.
func (s *Service) ProposeCodeFix(ctx context.Context, in NewCodeFix) (Proposal, error) {
	c, err := agentCaller(ctx, auth.RoleAdmin)
	if err != nil {
		return Proposal{}, fmt.Errorf("ProposeCodeFix: %w", err)
	}
	p, err := s.prepareCodeFix(ctx, c, in)
	if err != nil {
		return Proposal{}, fmt.Errorf("ProposeCodeFix: %w", err)
	}
	p.ID = uuid.NewString()
	p.RootID, p.Revision = p.ID, 1
	saved, err := s.repo.InsertProposal(ctx, p, s.now(), MaxOpenProposalsPerAgent)
	if err != nil {
		return Proposal{}, fmt.Errorf("ProposeCodeFix: %w", err)
	}
	s.record(ctx, c, AuditPropose, AuditTargetProp, saved.ID, proposalDetails(saved))
	return saved, nil
}

func (s *Service) prepareCodeFix(ctx context.Context, c caller, in NewCodeFix) (Proposal, error) {
	if _, scoped := estatescope.From(ctx); scoped {
		return Proposal{}, fmt.Errorf("%w: a code fix is not available to a credential limited to some accounts", ErrForbidden)
	}
	var err error
	p := Proposal{Kind: ProposalCodeFix, Action: CodeFixAction, Agent: c.agent, ProposedByUserID: c.user.ID, ProposedBy: c.name()}
	if p.FindingID, err = cleanID("finding_id", in.FindingID, true); err != nil {
		return Proposal{}, err
	}
	if in.WorkItemID != "" && !validID(in.WorkItemID) {
		return Proposal{}, fmt.Errorf("%w: work_item_id is not an id", ErrInvalid)
	}
	p.WorkItemID = in.WorkItemID
	repo, err := cleanID("repo", in.Repo, true)
	if err != nil {
		return Proposal{}, err
	}
	if !repoNameRE.MatchString(repo) {
		return Proposal{}, fmt.Errorf("%w: repo must be owner/name", ErrInvalid)
	}
	rawPath, err := cleanText("path", in.Path, false, MaxCodeFixPathRunes)
	if err != nil {
		return Proposal{}, err
	}
	// A path that names the whole repo ("", "/", "./") would let an approval of
	// one file cover any change.
	filePath := NormalizeCodeFixPath(rawPath)
	if filePath == "" {
		return Proposal{}, fmt.Errorf("%w: path must name a file or directory in the repo, not the repo itself", ErrInvalid)
	}
	reviewers, err := cleanText("reviewers", in.Reviewers, false, MaxCodeFixPathRunes)
	if err != nil {
		return Proposal{}, err
	}
	summary, err := cleanText("summary", in.Summary, true, MaxSummaryRunes)
	if err != nil {
		return Proposal{}, err
	}
	patch, err := cleanText("patch_summary", in.PatchSummary, false, MaxPatchSummaryRunes)
	if err != nil {
		return Proposal{}, err
	}
	for field, v := range map[string]string{"path": filePath, "reviewers": reviewers, "summary": summary} {
		if strings.IndexFunc(v, isHidden) >= 0 || strings.ContainsAny(v, "\n\r") {
			return Proposal{}, fmt.Errorf("%w: %s must be one line without control or invisible formatting characters", ErrInvalid, field)
		}
	}
	if p.Rationale, err = cleanText("rationale", in.Rationale, true, MaxRationaleRunes); err != nil {
		return Proposal{}, err
	}
	p.Params = map[string]string{ParamRepo: repo, ParamPath: filePath, ParamReviewers: reviewers, ParamSummary: summary, ParamPatchSummary: patch}
	p.Plan = fmt.Sprintf("Open a pull request in %s to change %s: %s", repo, filePath, summary)
	sum := sha256.Sum256([]byte(strings.Join([]string{ProposalCodeFix, p.FindingID, repo, filePath, summary, patch}, "\x00")))
	p.PlanHash = hex.EncodeToString(sum[:])
	return p, nil
}

// NormalizeCodeFixPath is a repo path as the code-fix flow compares it: rooted
// at the repo, cleaned of "." and ".." segments, without leading or trailing
// slashes. The repo itself is "".
func NormalizeCodeFixPath(p string) string {
	return strings.Trim(path.Clean("/"+strings.TrimSpace(p)), "/")
}

// reviseCodeFix supersedes a code_fix proposal. The repo, path and reviewers
// stay the plan's; the agent may change the summary, the patch summary and its
// rationale.
func (s *Service) reviseCodeFix(ctx context.Context, c caller, old Proposal, in NewProposal) (Proposal, error) {
	fix := NewCodeFix{
		FindingID: old.FindingID, Repo: old.Params[ParamRepo], Path: old.Params[ParamPath], Reviewers: old.Params[ParamReviewers],
		Summary: old.Params[ParamSummary], PatchSummary: old.Params[ParamPatchSummary], Rationale: in.Rationale, WorkItemID: old.WorkItemID,
	}
	if v, ok := in.Params[ParamSummary]; ok {
		fix.Summary = v
	}
	if v, ok := in.Params[ParamPatchSummary]; ok {
		fix.PatchSummary = v
	}
	next, err := s.prepareCodeFix(ctx, c, fix)
	if err != nil {
		return Proposal{}, fmt.Errorf("Revise: %w", err)
	}
	next.ID, next.RootID, next.Revision, next.SupersedesID = uuid.NewString(), old.RootID, old.Revision+1, old.ID
	saved, err := s.repo.InsertRevision(ctx, old.ID, next, s.now())
	if err != nil {
		return Proposal{}, fmt.Errorf("Revise: %w", err)
	}
	d := proposalDetails(saved)
	d["supersedes"] = old.ID
	d["superseded_status"] = old.Status
	s.record(ctx, c, AuditRevise, AuditTargetProp, saved.ID, d)
	return saved, nil
}
