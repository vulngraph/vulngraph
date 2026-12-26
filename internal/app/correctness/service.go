package correctness

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Repo persists reports and truth cases. PGRepo implements it.
type Repo interface {
	InsertReport(ctx context.Context, r Report, now time.Time, maxPerReporter, maxOpen int) (Report, error)
	GetReport(ctx context.Context, id string) (Report, error)
	ListReports(ctx context.Context, f ReportFilter) ([]Report, error)
	MoveReport(ctx context.Context, m Move, now time.Time) (Report, error)
	InsertCase(ctx context.Context, c TruthCase, now time.Time, maxCases int) (TruthCase, error)
	CaseForReport(ctx context.Context, reportID string) (TruthCase, error)
	ListCases(ctx context.Context, f CaseFilter) ([]TruthCase, error)
	RecordRun(ctx context.Context, caseID string, o Outcome, now time.Time) (TruthCase, bool, error)
	DeleteCase(ctx context.Context, id string) error
	CheckedVersion(ctx context.Context) (string, error)
	MarkVersionChecked(ctx context.Context, version string, now time.Time) error
}

// ReportFilter selects reports, newest first.
type ReportFilter struct {
	Statuses  []string
	SubjectID string
	Limit     int
}

// CaseFilter selects truth cases, oldest first.
type CaseFilter struct {
	States []string
	IDs    []string
	Limit  int
}

// Move is one manual move of a report.
type Move struct {
	ID, From, To, Note, By, FixProposalID string
}

// Limiter is a per-key token bucket. *auth.KeyedLimiter implements it.
type Limiter interface {
	Allow(key string) (bool, time.Duration)
}

// ProposalReader reads an agent proposal, to check the code fix a report
// names. *agentwork.Service implements it.
type ProposalReader interface {
	Get(ctx context.Context, id string) (agentwork.Proposal, error)
}

type Service struct {
	repo      Repo
	src       Sources
	proposals ProposalReader // nil: fix_proposed is refused
	reports   Limiter        // nil: reporting is refused
	rechecks  Limiter        // nil: re-checking now is refused
	// nowSlots bounds the probes every re-check-now request of this process
	// runs at once, together.
	nowSlots chan struct{}
	// budget bounds how long a scheduled run starts new probes.
	budget time.Duration
	now    func() time.Time
}

func NewService(repo Repo, src Sources) *Service {
	return &Service{repo: repo, src: src, nowSlots: make(chan struct{}, recheckConcurrency), budget: recheckBudget, now: time.Now}
}

// WithProposals wires the agent proposals a report's code fix is read from.
func (s *Service) WithProposals(p ProposalReader) *Service { s.proposals = p; return s }

// WithLimiters wires the per-user budgets of filing a report and of
// re-checking now. A budget left unwired refuses its call, never runs it
// unlimited.
func (s *Service) WithLimiters(reports, rechecks Limiter) *Service {
	s.reports, s.rechecks = reports, rechecks
	return s
}

// caller is who a request came from.
type caller struct {
	user  auth.User
	agent string // the agent credential, "" on a session
}

func (c caller) name() string {
	if c.agent != "" {
		return c.agent
	}
	if c.user.Email != "" {
		return c.user.Email
	}
	return c.user.ID
}

// callerWith reads the request's principal and holds it to role. An inventory
// key, which may only submit packages, is refused, and so is a credential
// limited to some accounts: a report names resources in any account.
func callerWith(ctx context.Context, role auth.Role) (caller, error) {
	u, ok := auth.UserFromContext(ctx)
	if !ok || u.ID == "" || auth.BypassFromContext(ctx) {
		return caller{}, fmt.Errorf("%w: no identified caller", ErrForbidden)
	}
	if _, scoped := estatescope.From(ctx); scoped {
		return caller{}, fmt.Errorf("%w: a credential limited to some accounts cannot use correctness reports", ErrForbidden)
	}
	c := caller{user: u}
	if k, ok := auth.APIKeyFromContext(ctx); ok {
		if k.Scope == auth.ScopeInventory {
			return caller{}, fmt.Errorf("%w: an inventory key cannot use correctness reports", ErrForbidden)
		}
		c.agent = k.Principal()
	}
	if u.Role.Privilege() < role.Privilege() {
		return caller{}, fmt.Errorf("%w: needs the %s role", ErrForbidden, role)
	}
	return c, nil
}

// allow takes n tokens for key from l. A budget left unwired refuses.
func allow(l Limiter, key, what string, n int) error {
	if l == nil {
		return fmt.Errorf("%w: %s has no rate limit configured, so it is disabled", ErrRateLimited, what)
	}
	for range n {
		if ok, wait := l.Allow(key); !ok {
			return &RateLimitError{Wait: wait}
		}
	}
	return nil
}

// Report files a report that one of Vulngraph's answers is wrong. Any
// signed-in role, rate-limited per user, at most MaxOpenReportsPerReporter
// open per reporter and MaxOpenReports in all.
func (s *Service) Report(ctx context.Context, in NewReport) (Report, error) {
	c, err := callerWith(ctx, auth.RoleViewer)
	if err != nil {
		return Report{}, fmt.Errorf("Report: %w", err)
	}
	r, err := cleanReport(in)
	if err != nil {
		return Report{}, fmt.Errorf("Report: %w", err)
	}
	if err := allow(s.reports, c.user.ID, "reporting", 1); err != nil {
		return Report{}, fmt.Errorf("Report: %w", err)
	}
	r.ID = uuid.NewString()
	r.ReporterKind, r.Reporter, r.ReporterUserID = ByPerson, c.name(), c.user.ID
	if c.agent != "" {
		r.ReporterKind = ByAgent
	}
	saved, err := s.repo.InsertReport(ctx, r, s.now(), MaxOpenReportsPerReporter, MaxOpenReports)
	if err != nil {
		return Report{}, fmt.Errorf("Report: %w", err)
	}
	return saved, nil
}

func cleanReport(in NewReport) (Report, error) {
	var r Report
	var err error
	if r.SubjectKind, r.SubjectID, err = cleanSubject(in.SubjectKind, in.SubjectID); err != nil {
		return Report{}, err
	}
	if r.Claim, err = cleanText("claim", in.Claim, true, MaxClaimRunes); err != nil {
		return Report{}, err
	}
	if r.Expected, err = cleanText("expected", in.Expected, true, MaxExpectedRunes); err != nil {
		return Report{}, err
	}
	if r.Evidence, err = cleanText("evidence", in.Evidence, false, MaxEvidenceRunes); err != nil {
		return Report{}, err
	}
	if r.Links, err = cleanLinks(in.Links); err != nil {
		return Report{}, err
	}
	return r, nil
}

// cleanLinks checks evidence links: absolute http or https URLs, stored as
// text and never fetched.
func cleanLinks(in []string) ([]string, error) {
	if len(in) > MaxLinks {
		return nil, fmt.Errorf("%w: at most %d links", ErrInvalid, MaxLinks)
	}
	out := make([]string, 0, len(in))
	for _, l := range in {
		l = strings.TrimSpace(l)
		u, err := url.Parse(l)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || len(l) > MaxLinkBytes ||
			strings.IndexFunc(l, isHidden) >= 0 {
			return nil, fmt.Errorf("%w: each link must be an absolute http or https URL of at most %d bytes", ErrInvalid, MaxLinkBytes)
		}
		out = append(out, l)
	}
	return out, nil
}

// Get returns one report and its truth case, if it has one. Any signed-in role.
func (s *Service) Get(ctx context.Context, id string) (Report, *TruthCase, error) {
	if _, err := callerWith(ctx, auth.RoleViewer); err != nil {
		return Report{}, nil, fmt.Errorf("Get: %w", err)
	}
	if !validID(id) {
		return Report{}, nil, fmt.Errorf("Get: %w", ErrNotFound)
	}
	r, err := s.repo.GetReport(ctx, id)
	if err != nil {
		return Report{}, nil, fmt.Errorf("Get: %w", err)
	}
	c, err := s.repo.CaseForReport(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return r, nil, nil
	}
	if err != nil {
		return Report{}, nil, fmt.Errorf("Get: %w", err)
	}
	return r, &c, nil
}

func clampLimit(n int) int {
	if n <= 0 {
		return DefaultListLimit
	}
	return min(n, MaxListLimit)
}

func checkAll(field string, values, allowed []string) error {
	for _, v := range values {
		if !slices.Contains(allowed, v) {
			return fmt.Errorf("%w: %s must be among %s", ErrInvalid, field, strings.Join(allowed, ", "))
		}
	}
	return nil
}

// List returns reports, newest first, and whether more matched than the
// limit. Any signed-in role.
func (s *Service) List(ctx context.Context, f ReportFilter) ([]Report, bool, error) {
	if _, err := callerWith(ctx, auth.RoleViewer); err != nil {
		return nil, false, fmt.Errorf("List: %w", err)
	}
	if err := checkAll("status", f.Statuses, ReportStatuses); err != nil {
		return nil, false, fmt.Errorf("List: %w", err)
	}
	limit := clampLimit(f.Limit)
	f.Limit = limit + 1
	rs, err := s.repo.ListReports(ctx, f)
	if err != nil {
		return nil, false, fmt.Errorf("List: %w", err)
	}
	if len(rs) > limit {
		return rs[:limit], true, nil
	}
	return rs, false, nil
}

// Move moves a report through its lifecycle by hand (CanMove). Admins only.
// fix_proposed names the code_fix proposal (ADR 107) that fixes it.
func (s *Service) Move(ctx context.Context, id, to, note, fixProposalID string) (Report, error) {
	c, err := callerWith(ctx, auth.RoleAdmin)
	if err != nil {
		return Report{}, fmt.Errorf("Move: %w", err)
	}
	if !validID(id) {
		return Report{}, fmt.Errorf("Move: %w", ErrNotFound)
	}
	if note, err = cleanText("note", note, false, MaxNoteRunes); err != nil {
		return Report{}, fmt.Errorf("Move: %w", err)
	}
	r, err := s.repo.GetReport(ctx, id)
	if err != nil {
		return Report{}, fmt.Errorf("Move: %w", err)
	}
	to = strings.TrimSpace(to)
	if !CanMove(r.Status, to) {
		return Report{}, fmt.Errorf("Move: %w: a %s report cannot be moved to %q by hand", ErrWrongState, r.Status, to)
	}
	fix := r.FixProposalID
	switch {
	case to == StatusFixProposed:
		if fix, err = s.checkCodeFix(ctx, fixProposalID); err != nil {
			return Report{}, fmt.Errorf("Move: %w", err)
		}
	case strings.TrimSpace(fixProposalID) != "":
		return Report{}, fmt.Errorf("Move: %w: fix_proposal_id is only taken with status fix_proposed", ErrInvalid)
	}
	saved, err := s.repo.MoveReport(ctx, Move{ID: id, From: r.Status, To: to, Note: note, By: c.name(), FixProposalID: fix}, s.now())
	if err != nil {
		return Report{}, fmt.Errorf("Move: %w", err)
	}
	return saved, nil
}

func (s *Service) checkCodeFix(ctx context.Context, id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", fmt.Errorf("%w: fix_proposed needs fix_proposal_id, the code_fix proposal that fixes it", ErrInvalid)
	}
	if s.proposals == nil {
		return "", fmt.Errorf("%w: agent proposals are not available on this server", ErrInvalid)
	}
	p, err := s.proposals.Get(ctx, id)
	if errors.Is(err, agentwork.ErrNotFound) {
		return "", fmt.Errorf("%w: no proposal %q", ErrInvalid, id)
	}
	if err != nil {
		return "", fmt.Errorf("read proposal: %w", err)
	}
	if p.Kind != agentwork.ProposalCodeFix {
		return "", fmt.Errorf("%w: proposal %q is a %s proposal, not a code_fix", ErrInvalid, id, p.Kind)
	}
	return p.ID, nil
}

// Pin turns a confirmed report into a truth case. Admins only, at most
// MaxTruthCases cases, one per report.
func (s *Service) Pin(ctx context.Context, in NewTruthCase) (TruthCase, error) {
	c, err := callerWith(ctx, auth.RoleAdmin)
	if err != nil {
		return TruthCase{}, fmt.Errorf("Pin: %w", err)
	}
	if !validID(in.ReportID) {
		return TruthCase{}, fmt.Errorf("Pin: %w", ErrNotFound)
	}
	p, field, err := checkProbe(in.Probe, in.Field)
	if err != nil {
		return TruthCase{}, fmt.Errorf("Pin: %w", err)
	}
	pred := strings.TrimSpace(in.Predicate)
	if err := CheckExpected(pred, in.Expected); err != nil {
		return TruthCase{}, fmt.Errorf("Pin: %w", err)
	}
	r, err := s.repo.GetReport(ctx, in.ReportID)
	if err != nil {
		return TruthCase{}, fmt.Errorf("Pin: %w", err)
	}
	if !Pinnable(r.Status) {
		return TruthCase{}, fmt.Errorf("Pin: %w: only a confirmed report is pinned, and this one is %s", ErrWrongState, r.Status)
	}
	subjectID := r.SubjectID
	switch {
	case strings.TrimSpace(in.SubjectID) != "":
		if _, subjectID, err = cleanSubject(p.subject, in.SubjectID); err != nil {
			return TruthCase{}, fmt.Errorf("Pin: %w", err)
		}
	case r.SubjectKind != p.subject:
		return TruthCase{}, fmt.Errorf("Pin: %w: %s reads a %s and the report is about a %s; pass subject_id", ErrInvalid, in.Probe, p.subject, r.SubjectKind)
	}
	if p.checkSubject != nil {
		if err := p.checkSubject(subjectID); err != nil {
			return TruthCase{}, fmt.Errorf("Pin: %w", err)
		}
	}
	tc := TruthCase{
		ID: uuid.NewString(), ReportID: r.ID, SubjectKind: p.subject, SubjectID: subjectID,
		Probe: strings.TrimSpace(in.Probe), Field: field, Predicate: pred, Expected: in.Expected,
		State: CasePending, PinnedBy: c.name(),
	}
	if err := s.checkFieldLive(ctx, tc); err != nil {
		return TruthCase{}, fmt.Errorf("Pin: %w", err)
	}
	saved, err := s.repo.InsertCase(ctx, tc, s.now(), MaxTruthCases)
	if err != nil {
		return TruthCase{}, fmt.Errorf("Pin: %w", err)
	}
	return saved, nil
}

// checkFieldLive reads the case's probe once and refuses a field the read
// does not carry: a mistyped or renamed path, or an omitted zero value, would
// otherwise be pinned as a case that can never be judged. A read that fails
// is refused too, since the path cannot be checked.
func (s *Service) checkFieldLive(ctx context.Context, c TruthCase) error {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	obs, err := observe(pctx, s.src, c)
	if err != nil {
		log.FromContext(ctx).Debug().Err(err).Str("probe", c.Probe).Msg("correctness: pin-time read failed")
		return fmt.Errorf("%w: the field could not be checked now (%s); retry when it reads", ErrInvalid, readDetail(err))
	}
	if obs.Absent {
		return fmt.Errorf("%w: %s's read of this subject has no field %q; check the path", ErrInvalid, c.Probe, c.Field)
	}
	return nil
}

// Unpin deletes a truth case, so the cap is not permanent. Admins only. The
// report keeps its status.
func (s *Service) Unpin(ctx context.Context, id string) error {
	if _, err := callerWith(ctx, auth.RoleAdmin); err != nil {
		return fmt.Errorf("Unpin: %w", err)
	}
	if !validID(id) {
		return fmt.Errorf("Unpin: %w", ErrNotFound)
	}
	if err := s.repo.DeleteCase(ctx, id); err != nil {
		return fmt.Errorf("Unpin: %w", err)
	}
	return nil
}

// Cases returns truth cases, oldest first, and whether more matched than the
// limit. Any signed-in role.
func (s *Service) Cases(ctx context.Context, f CaseFilter) ([]TruthCase, bool, error) {
	if _, err := callerWith(ctx, auth.RoleViewer); err != nil {
		return nil, false, fmt.Errorf("Cases: %w", err)
	}
	if err := checkAll("state", f.States, CaseStates); err != nil {
		return nil, false, fmt.Errorf("Cases: %w", err)
	}
	limit := clampLimit(f.Limit)
	f.Limit = limit + 1
	cs, err := s.repo.ListCases(ctx, f)
	if err != nil {
		return nil, false, fmt.Errorf("Cases: %w", err)
	}
	if len(cs) > limit {
		return cs[:limit], true, nil
	}
	return cs, false, nil
}
