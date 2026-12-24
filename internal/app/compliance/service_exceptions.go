package compliance

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/pkg/concurrent"
)

// ExceptionStore keeps the intended exceptions. PGExceptionRepo implements it.
type ExceptionStore interface {
	// Upsert records e; re-marking an existing (control, check, resource)
	// keeps its CreatedBy and CreatedAt.
	Upsert(ctx context.Context, e Exception) (Exception, error)
	// Get and Delete return ErrExceptionNotFound when there is none.
	Get(ctx context.Context, controlID, checkID, resourceID string) (Exception, error)
	Delete(ctx context.Context, controlID, checkID, resourceID string) error
	// List returns every exception, expired ones included.
	List(ctx context.Context) ([]Exception, error)
}

// Auditor writes an audit_events row. audit.Service implements it.
type Auditor interface {
	Record(ctx context.Context, action, targetType, targetID string, details map[string]any)
}

// WithExceptions wires the intended exceptions and the audit trail their
// changes are recorded in. Without it no exception exists and none can be
// made.
func (s *Service) WithExceptions(store ExceptionStore, audit Auditor) *Service {
	s.exceptions, s.audit = store, audit
	return s
}

// exceptionKey validates a (control, check, resource) an exception is made
// or revoked for.
func exceptionKey(controlID, checkID, resourceID string) (string, error) {
	c, ok := controlByID(controlID)
	switch {
	case !ok:
		return "", fmt.Errorf("%q: %w", controlID, ErrUnknownControl)
	case !slices.Contains(c.CheckIDs, checkID):
		return "", fmt.Errorf("%s/%q: %w", controlID, checkID, ErrCheckNotInControl)
	}
	resourceID = strings.TrimSpace(resourceID)
	if resourceID == "" {
		return "", ErrMissingResource
	}
	return resourceID, nil
}

// MarkIntended records a person's decision that resourceID is intentionally
// out of what checkID requires for controlID, until expiresAt. It covers that
// one check: the same resource failing another of the control's checks still
// fails the control. Only a resource the check fails on now can be marked, so
// an exception always names something someone looked at. Admin and session
// only (the router); nothing creates one on its own. Re-marking keeps who
// marked it first and when; the audit row records the previous expiry.
func (s *Service) MarkIntended(ctx context.Context, controlID, checkID, resourceID, reason, actor string, expiresAt time.Time) (Exception, error) {
	if s.exceptions == nil || s.audit == nil {
		return Exception{}, errors.New("MarkIntended: exceptions are not wired")
	}
	resourceID, err := exceptionKey(controlID, checkID, resourceID)
	if err != nil {
		return Exception{}, fmt.Errorf("MarkIntended: %w", err)
	}
	if reason = strings.TrimSpace(reason); reason == "" {
		return Exception{}, ErrMissingReason
	}
	if err := suppress.ValidateExpiry(s.now(), expiresAt); err != nil {
		return Exception{}, fmt.Errorf("MarkIntended: %w", err)
	}
	sets, err := s.findings.OpenResourceSets(ctx, []string{checkID})
	if err != nil {
		return Exception{}, fmt.Errorf("MarkIntended: %w", err)
	}
	if !slices.Contains(sets[checkID].Resources, resourceID) {
		return Exception{}, fmt.Errorf("MarkIntended %s/%s on %s: %w", controlID, checkID, resourceID, ErrResourceNotFailing)
	}
	prev, err := s.exceptions.Get(ctx, controlID, checkID, resourceID)
	remark := err == nil
	if err != nil && !errors.Is(err, ErrExceptionNotFound) {
		return Exception{}, fmt.Errorf("MarkIntended: %w", err)
	}
	e, err := s.exceptions.Upsert(ctx, Exception{ControlID: controlID, CheckID: checkID, ResourceID: resourceID, Reason: reason,
		CreatedBy: actor, ExpiresAt: expiresAt})
	if err != nil {
		return Exception{}, fmt.Errorf("MarkIntended: %w", err)
	}
	details := map[string]any{"control_id": controlID, "check_id": checkID, "resource_id": resourceID, "reason": reason,
		"expires_at": expiresAt.UTC().Format(time.RFC3339)}
	if remark {
		details["previous_expires_at"] = prev.ExpiresAt.UTC().Format(time.RFC3339)
		details["previous_reason"] = prev.Reason
	}
	s.audit.Record(ctx, AuditActionExceptionCreate, AuditTargetException, exceptionTarget(controlID, checkID, resourceID), details)
	return e, nil
}

// RevokeIntended removes an exception, so the check fails the control on
// the resource again. Audited.
func (s *Service) RevokeIntended(ctx context.Context, controlID, checkID, resourceID string) error {
	if s.exceptions == nil || s.audit == nil {
		return errors.New("RevokeIntended: exceptions are not wired")
	}
	resourceID, err := exceptionKey(controlID, checkID, resourceID)
	if err != nil {
		return fmt.Errorf("RevokeIntended: %w", err)
	}
	if err := s.exceptions.Delete(ctx, controlID, checkID, resourceID); err != nil {
		return fmt.Errorf("RevokeIntended: %w", err)
	}
	s.audit.Record(ctx, AuditActionExceptionRevoke, AuditTargetException, exceptionTarget(controlID, checkID, resourceID), map[string]any{
		"control_id": controlID, "check_id": checkID, "resource_id": resourceID,
	})
	return nil
}

func exceptionTarget(controlID, checkID, resourceID string) string {
	return controlID + " " + checkID + " " + resourceID
}

func controlByID(id string) (Control, bool) {
	for _, c := range controls {
		if c.ID == id {
			return c, true
		}
	}
	return Control{}, false
}

// exceptionIndex is the unexpired exceptions by control, check and resource.
type exceptionIndex map[string]map[string]map[string]Exception

// activeExceptions is the unexpired exceptions. An expired exception stops
// applying the moment it expires. A store that cannot be read is an error,
// never "no exceptions".
func (s *Service) activeExceptions(ctx context.Context) (exceptionIndex, error) {
	out := exceptionIndex{}
	if s.exceptions == nil {
		return out, nil
	}
	all, err := s.exceptions.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("activeExceptions: %w", err)
	}
	now := s.now()
	for _, e := range all {
		if e.Expired(now) {
			continue
		}
		if out[e.ControlID] == nil {
			out[e.ControlID] = map[string]map[string]Exception{}
		}
		if out[e.ControlID][e.CheckID] == nil {
			out[e.ControlID][e.CheckID] = map[string]Exception{}
		}
		out[e.ControlID][e.CheckID][e.ResourceID] = e
	}
	return out, nil
}

// liveEvidence is what the rollup reads about the controls' live checks:
// distinct resource counts per control and per check for every one, and the
// resource IDs only for the controls that have an active exception, whose
// counts must leave the excepted resources out, and per control/check how the
// findings no exception sets aside were graded.
type liveEvidence struct {
	byControl map[string]finding.ResourceCount
	byCheck   map[string]finding.ResourceCount
	sets      map[string]finding.CheckResources
	grades    map[finding.ControlCheck]finding.GradeCounts
}

// readLiveEvidence reads liveEvidence: one count query over the live mapped
// checks, one grade query over the same pairs less the excepted resources, and
// the resource sets of the checks of controls with an exception.
func (s *Service) readLiveEvidence(ctx context.Context, live map[string]bool, exc exceptionIndex) (liveEvidence, error) {
	ev := liveEvidence{byControl: map[string]finding.ResourceCount{}, byCheck: map[string]finding.ResourceCount{},
		sets: map[string]finding.CheckResources{}, grades: map[finding.ControlCheck]finding.GradeCounts{}}
	var pairs []finding.ControlCheck
	var excepted []string
	var setAside []finding.ControlCheckResource
	for _, c := range controls {
		for _, id := range c.CheckIDs {
			if !live[id] {
				continue
			}
			pairs = append(pairs, finding.ControlCheck{Control: c.ID, Check: id})
			if len(exc[c.ID]) > 0 {
				excepted = append(excepted, id)
			}
			for res := range exc[c.ID][id] {
				setAside = append(setAside, finding.ControlCheckResource{Control: c.ID, Check: id, Resource: res})
			}
		}
	}
	if len(pairs) == 0 {
		return ev, nil
	}
	// The counts, the grades and the excepted checks' resource sets are
	// independent reads.
	reads := []func(context.Context) error{func(ctx context.Context) (err error) {
		ev.byControl, ev.byCheck, err = s.findings.OpenResourceCounts(ctx, pairs)
		return err
	}, func(ctx context.Context) (err error) {
		ev.grades, err = s.findings.OpenGradeCounts(ctx, pairs, setAside)
		return err
	}}
	if len(excepted) > 0 {
		slices.Sort(excepted)
		excepted = slices.Compact(excepted)
		reads = append(reads, func(ctx context.Context) (err error) {
			ev.sets, err = s.findings.OpenResourceSets(ctx, excepted)
			return err
		})
	}
	if err := concurrent.Reads(ctx, reads...); err != nil {
		return liveEvidence{}, fmt.Errorf("readLiveEvidence: %w", err)
	}
	return ev, nil
}

// controlEvidence is what fails one control once its exceptions are applied.
type controlEvidence struct {
	// failing is the control's checks that still fail it.
	failing map[string]bool
	// remaining is, per failing check, the resources no exception sets aside;
	// unknown marks a failing check whose resources are not all named.
	remaining map[string]int
	unknown   map[string]bool
	// intendedByCheck counts, per check, the failing resources an exception
	// sets aside; intended counts them distinct across the control.
	intendedByCheck map[string]int
	intended        int
	// graded is, per failing check, how its remaining findings were graded;
	// nil when no grade was read for it.
	graded map[string]*GradedFindings
	// resources is the distinct remaining failing resources across the
	// control's checks; resourcesKnown is false when that is no measurement.
	resources      int
	resourcesKnown bool
}

// evidenceFor applies a control's exceptions to its live checks. A check
// stops failing the control only when every resource it fails on is excepted
// for that check: an exception names a check and a resource, so a finding that
// names no resource, a live check whose resources were not read, or the same
// resource failing another check still fails it.
func evidenceFor(c Control, live map[string]bool, ev liveEvidence, exc map[string]map[string]Exception) controlEvidence {
	ce := controlEvidence{failing: map[string]bool{}, remaining: map[string]int{}, unknown: map[string]bool{}, intendedByCheck: map[string]int{},
		graded: map[string]*GradedFindings{}}
	for _, id := range c.CheckIDs {
		if live[id] {
			ce.graded[id] = gradedOf(ev.grades[finding.ControlCheck{Control: c.ID, Check: id}])
		}
	}
	if len(exc) == 0 {
		for _, id := range c.CheckIDs {
			if !live[id] {
				continue
			}
			rc, read := ev.byCheck[id]
			ce.failing[id], ce.remaining[id], ce.unknown[id] = true, rc.Resources, !read || rc.Unnamed || rc.Resources == 0
		}
		rc, read := ev.byControl[c.ID]
		ce.resources, ce.resourcesKnown = rc.Resources, read && !rc.Unnamed && rc.Resources > 0
		for id := range ce.failing {
			ce.resourcesKnown = ce.resourcesKnown && !ce.unknown[id]
		}
		return ce
	}
	intended, rest := map[string]bool{}, map[string]bool{}
	known := true
	for _, id := range c.CheckIDs {
		if !live[id] {
			continue
		}
		cr, read := ev.sets[id]
		n := 0
		for _, r := range cr.Resources {
			if _, set := exc[id][r]; set {
				intended[r] = true
				ce.intendedByCheck[id]++
				continue
			}
			rest[r] = true
			n++
		}
		unnamed := !read || cr.Unnamed || len(cr.Resources) == 0
		if unnamed || n > 0 {
			ce.failing[id], ce.remaining[id], ce.unknown[id] = true, n, unnamed
			known = known && !unnamed
		}
	}
	ce.intended, ce.resources, ce.resourcesKnown = len(intended), len(rest), known && len(rest) > 0
	return ce
}

// failingChecksOf is a failing control's failing checks with their remaining
// and intended resource counts.
func (s *Service) failingChecksOf(c Control, ce controlEvidence) []FailingCheck {
	var out []FailingCheck
	for _, id := range c.CheckIDs {
		if !ce.failing[id] {
			continue
		}
		fc := s.failingCheck(id)
		fc.Resources, fc.ResourcesKnown, fc.Intended = ce.remaining[id], !ce.unknown[id], ce.intendedByCheck[id]
		fc.Graded = ce.graded[id]
		out = append(out, fc)
	}
	return out
}

// severityRank orders graded severities, worst highest; an unrecognised one
// ranks below every known severity.
var severityRank = map[string]int{
	string(finding.SeverityInfo): 1, string(finding.SeverityLow): 2, string(finding.SeverityMedium): 3,
	string(finding.SeverityHigh): 4, string(finding.SeverityCritical): 5,
}

// gradedOf is one check's grade counts as reported: nil when no finding was
// counted (not measured, never an empty distribution); a finding enrichment
// has not scored is Unscored, never the lowest band.
func gradedOf(g finding.GradeCounts) *GradedFindings {
	n := g.Findings()
	if n == 0 {
		return nil
	}
	out := &GradedFindings{Findings: n, BySeverity: map[string]int{}, ByScoreBand: map[string]int{}}
	for _, sev := range slices.Sorted(maps.Keys(g.BySeverity)) {
		out.BySeverity[string(sev)] += g.BySeverity[sev]
		if out.MaxSeverity == "" || severityRank[string(sev)] > severityRank[out.MaxSeverity] {
			out.MaxSeverity = string(sev)
		}
	}
	for band, c := range g.ByScoreBand {
		if band == "" {
			out.Unscored += c
			continue
		}
		out.ByScoreBand[band] += c
	}
	return out
}

// exceptionsOf is a control's active exceptions, by check then resource.
func exceptionsOf(exc map[string]map[string]Exception) []Exception {
	var out []Exception
	for _, byRes := range exc {
		for _, e := range byRes {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b Exception) int {
		return strings.Compare(a.CheckID+"\x00"+a.ResourceID, b.CheckID+"\x00"+b.ResourceID)
	})
	return out
}
