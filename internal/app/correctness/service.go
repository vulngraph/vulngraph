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
	"golang.org/x/sync/errgroup"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/auth"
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

const (
	// probeTimeout bounds one probe's read.
	probeTimeout = 30 * time.Second
	// recheckConcurrency is how many probes run at once.
	recheckConcurrency = 4
)

type Service struct {
	repo      Repo
	src       Sources
	proposals ProposalReader // nil: fix_proposed is refused
	reports   Limiter        // nil: reporting is refused
	rechecks  Limiter        // nil: re-checking now is refused
	now       func() time.Time
}

func NewService(repo Repo, src Sources) *Service {
	return &Service{repo: repo, src: src, now: time.Now}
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
// key, which may only submit packages, is refused.
func callerWith(ctx context.Context, role auth.Role) (caller, error) {
	u, ok := auth.UserFromContext(ctx)
	if !ok || u.ID == "" || auth.BypassFromContext(ctx) {
		return caller{}, fmt.Errorf("%w: no identified caller", ErrForbidden)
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

func allow(l Limiter, key, what string) error {
	if l == nil {
		return fmt.Errorf("%w: %s has no rate limit configured, so it is disabled", ErrRateLimited, what)
	}
	if ok, wait := l.Allow(key); !ok {
		return fmt.Errorf("%w: retry in %ds", ErrRateLimited, max(1, int(wait.Seconds()+0.999)))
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
	if err := allow(s.reports, c.user.ID, "reporting"); err != nil {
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
	tc := TruthCase{
		ID: uuid.NewString(), ReportID: r.ID, SubjectKind: p.subject, SubjectID: subjectID,
		Probe: strings.TrimSpace(in.Probe), Field: field, Predicate: pred, Expected: in.Expected,
		State: CasePending, PinnedBy: c.name(),
	}
	saved, err := s.repo.InsertCase(ctx, tc, s.now(), MaxTruthCases)
	if err != nil {
		return TruthCase{}, fmt.Errorf("Pin: %w", err)
	}
	return saved, nil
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

// RecheckNow runs the probes of the cases named, or of the first limit cases,
// and returns each result. It is read-only: nothing is recorded, and no state
// moves; only the scheduled re-check records. Any signed-in role,
// rate-limited per user, at most MaxRecheckNow cases.
func (s *Service) RecheckNow(ctx context.Context, ids []string, limit int) ([]Outcome, error) {
	c, err := callerWith(ctx, auth.RoleViewer)
	if err != nil {
		return nil, fmt.Errorf("RecheckNow: %w", err)
	}
	if len(ids) > MaxRecheckNow {
		return nil, fmt.Errorf("RecheckNow: %w: at most %d case ids", ErrInvalid, MaxRecheckNow)
	}
	for _, id := range ids {
		if !validID(id) {
			return nil, fmt.Errorf("RecheckNow: %w: %q is not a truth case id", ErrInvalid, id)
		}
	}
	if limit <= 0 || limit > MaxRecheckNow {
		limit = MaxRecheckNow
	}
	if err := allow(s.rechecks, c.user.ID, "re-checking"); err != nil {
		return nil, fmt.Errorf("RecheckNow: %w", err)
	}
	cases, err := s.repo.ListCases(ctx, CaseFilter{IDs: ids, Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("RecheckNow: %w", err)
	}
	return s.runAll(ctx, cases), nil
}

// RecheckAll runs every truth case's probe, records each result, and records
// version as checked. It is the scheduled re-check's: no caller is checked,
// and no transport serves it.
func (s *Service) RecheckAll(ctx context.Context, version string) (Summary, error) {
	cases, err := s.repo.ListCases(ctx, CaseFilter{Limit: MaxTruthCases})
	if err != nil {
		return Summary{}, fmt.Errorf("RecheckAll: %w", err)
	}
	var sum Summary
	var failed error
	for _, o := range s.runAll(ctx, cases) {
		_, regressed, err := s.repo.RecordRun(ctx, o.CaseID, o, s.now())
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("record %s: %w", o.CaseID, err))
			continue
		}
		sum.Total++
		switch o.Result {
		case ResultPass:
			sum.Pass++
		case ResultFail:
			sum.Fail++
		default:
			sum.Unknown++
		}
		if regressed {
			sum.RegressedCount++
			if len(sum.Regressed) < MaxSummaryRegressed {
				sum.Regressed = append(sum.Regressed, o.CaseID)
			}
		}
	}
	if failed != nil {
		return sum, fmt.Errorf("RecheckAll: %w", failed)
	}
	if err := s.repo.MarkVersionChecked(ctx, version, s.now()); err != nil {
		return sum, fmt.Errorf("RecheckAll: %w", err)
	}
	return sum, nil
}

// CheckedVersion is the binary version the last completed re-check ran
// under, "" when none has completed.
func (s *Service) CheckedVersion(ctx context.Context) (string, error) {
	v, err := s.repo.CheckedVersion(ctx)
	if err != nil {
		return "", fmt.Errorf("CheckedVersion: %w", err)
	}
	return v, nil
}

// runAll runs the cases' probes, recheckConcurrency at a time. A probe that
// panics is logged and reads unknown.
func (s *Service) runAll(ctx context.Context, cases []TruthCase) []Outcome {
	out := make([]Outcome, len(cases))
	var g errgroup.Group
	g.SetLimit(recheckConcurrency)
	for i, c := range cases {
		g.Go(func() error {
			defer func() {
				if p := recover(); p != nil {
					log.FromContext(ctx).Error().Any("panic", p).Str("truth_case", c.ID).Msg("correctness: probe panicked")
					out[i] = outcome(c, ResultUnknown, "", "the probe failed")
				}
			}()
			out[i] = s.evaluate(ctx, c)
			return nil
		})
	}
	_ = g.Wait() // every Go returns nil
	return out
}

func (s *Service) evaluate(ctx context.Context, c TruthCase) Outcome {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	obs, readErr := observe(pctx, s.src, c)
	if readErr != nil {
		log.FromContext(ctx).Debug().Err(readErr).Str("truth_case", c.ID).Str("probe", c.Probe).Msg("correctness: probe could not read; the case reads unknown")
	}
	result, detail := Evaluate(obs, readErr, c.Predicate, c.Expected)
	return outcome(c, result, observedText(obs, readErr), detail)
}

func outcome(c TruthCase, result, observed, detail string) Outcome {
	return Outcome{
		CaseID: c.ID, ReportID: c.ReportID, Probe: c.Probe, Field: c.Field, Predicate: c.Predicate,
		Result: result, Observed: observed, Detail: detail, State: c.State,
	}
}
