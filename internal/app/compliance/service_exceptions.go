package compliance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
)

// ExceptionStore keeps the intended exceptions. PGExceptionRepo implements it.
type ExceptionStore interface {
	Upsert(ctx context.Context, e Exception) (Exception, error)
	// Delete removes one exception; ErrExceptionNotFound when there is none.
	Delete(ctx context.Context, controlID, resourceID string) error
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

// maxListedResources bounds the resource IDs a failing check lists; its
// Resources count is always the full one.
const maxListedResources = 50

// MarkIntended records a person's decision that resourceID is intentionally
// out of controlID's requirement, until expiresAt. Only a resource the control
// fails on now can be marked, so an exception always names something someone
// looked at. Admin and session only (the router); nothing creates one on its
// own. Audited.
func (s *Service) MarkIntended(ctx context.Context, controlID, resourceID, reason, actor string, expiresAt time.Time) (Exception, error) {
	if s.exceptions == nil || s.audit == nil {
		return Exception{}, errors.New("MarkIntended: exceptions are not wired")
	}
	c, ok := controlByID(controlID)
	if !ok {
		return Exception{}, fmt.Errorf("MarkIntended %q: %w", controlID, ErrUnknownControl)
	}
	reason, resourceID = strings.TrimSpace(reason), strings.TrimSpace(resourceID)
	switch {
	case resourceID == "":
		return Exception{}, ErrMissingResource
	case reason == "":
		return Exception{}, ErrMissingReason
	}
	if err := suppress.ValidateExpiry(s.now(), expiresAt); err != nil {
		return Exception{}, fmt.Errorf("MarkIntended: %w", err)
	}
	sets, err := s.findings.OpenResourceSets(ctx, c.CheckIDs)
	if err != nil {
		return Exception{}, fmt.Errorf("MarkIntended: %w", err)
	}
	failsOn := false
	for _, cr := range sets {
		failsOn = failsOn || slices.Contains(cr.Resources, resourceID)
	}
	if !failsOn {
		return Exception{}, fmt.Errorf("MarkIntended %s on %s: %w", controlID, resourceID, ErrResourceNotFailing)
	}
	e, err := s.exceptions.Upsert(ctx, Exception{ControlID: controlID, ResourceID: resourceID, Reason: reason,
		CreatedBy: actor, ExpiresAt: expiresAt})
	if err != nil {
		return Exception{}, fmt.Errorf("MarkIntended: %w", err)
	}
	s.audit.Record(ctx, AuditActionExceptionCreate, AuditTargetException, exceptionTarget(controlID, resourceID), map[string]any{
		"control_id": controlID, "resource_id": resourceID, "reason": reason, "expires_at": expiresAt.UTC().Format(time.RFC3339),
	})
	return e, nil
}

// RevokeIntended removes an exception, so the control fails on the resource
// again. Audited.
func (s *Service) RevokeIntended(ctx context.Context, controlID, resourceID string) error {
	if s.exceptions == nil || s.audit == nil {
		return errors.New("RevokeIntended: exceptions are not wired")
	}
	if err := s.exceptions.Delete(ctx, controlID, resourceID); err != nil {
		return fmt.Errorf("RevokeIntended: %w", err)
	}
	s.audit.Record(ctx, AuditActionExceptionRevoke, AuditTargetException, exceptionTarget(controlID, resourceID), map[string]any{
		"control_id": controlID, "resource_id": resourceID,
	})
	return nil
}

func exceptionTarget(controlID, resourceID string) string { return controlID + " " + resourceID }

func controlByID(id string) (Control, bool) {
	for _, c := range controls {
		if c.ID == id {
			return c, true
		}
	}
	return Control{}, false
}

// activeExceptions is the unexpired exceptions, by control then resource. An
// expired exception stops applying the moment it expires. A store that cannot
// be read is an error, never "no exceptions".
func (s *Service) activeExceptions(ctx context.Context) (map[string]map[string]Exception, error) {
	out := map[string]map[string]Exception{}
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
			out[e.ControlID] = map[string]Exception{}
		}
		out[e.ControlID][e.ResourceID] = e
	}
	return out, nil
}

// liveResourceSets reads, for every mapped check with an open live finding,
// the resources it fails on (finding.OpenResourceSets, the failing set's own
// definition of open and alive).
func (s *Service) liveResourceSets(ctx context.Context, live map[string]bool) (map[string]finding.CheckResources, error) {
	var ids []string
	for _, c := range controls {
		for _, id := range c.CheckIDs {
			if live[id] {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return map[string]finding.CheckResources{}, nil
	}
	slices.Sort(ids)
	sets, err := s.findings.OpenResourceSets(ctx, slices.Compact(ids))
	if err != nil {
		return nil, fmt.Errorf("liveResourceSets: %w", err)
	}
	return sets, nil
}

// controlEvidence is what fails one control once its exceptions are applied.
type controlEvidence struct {
	// failing is the control's checks that still fail it.
	failing map[string]bool
	// remaining is, per failing check, the sorted resources no exception sets
	// aside; unknown marks a failing check whose resources are not all named.
	remaining map[string][]string
	unknown   map[string]bool
	// intended counts the distinct failing resources an exception sets aside.
	intended int
}

// evidenceFor applies a control's exceptions to its live checks. A check stops
// failing the control only when every resource it fails on is set aside: an
// exception names a resource, so a finding that names none, or a live check
// whose resources were not read, still fails it.
func evidenceFor(c Control, live map[string]bool, sets map[string]finding.CheckResources, exc map[string]Exception) controlEvidence {
	ce := controlEvidence{failing: map[string]bool{}, remaining: map[string][]string{}, unknown: map[string]bool{}}
	intended := map[string]bool{}
	for _, id := range c.CheckIDs {
		if !live[id] {
			continue
		}
		cr, read := sets[id]
		var rest []string
		for _, r := range cr.Resources {
			if _, set := exc[r]; set {
				intended[r] = true
				continue
			}
			rest = append(rest, r)
		}
		unnamed := !read || cr.Unnamed || len(cr.Resources) == 0
		if unnamed || len(rest) > 0 {
			slices.Sort(rest)
			ce.failing[id], ce.remaining[id], ce.unknown[id] = true, rest, unnamed
		}
	}
	ce.intended = len(intended)
	return ce
}

// failingChecksOf is a failing control's failing checks with their remaining
// resources, and the distinct count across them (known false when a failing
// check's count is not a measurement).
func (s *Service) failingChecksOf(c Control, ce controlEvidence) ([]FailingCheck, int, bool) {
	var out []FailingCheck
	seen, known := map[string]bool{}, true
	for _, id := range c.CheckIDs {
		if !ce.failing[id] {
			continue
		}
		rest := ce.remaining[id]
		fc := s.failingCheck(id)
		fc.Resources, fc.ResourcesKnown = len(rest), !ce.unknown[id]
		fc.ResourceIDs = rest[:min(len(rest), maxListedResources)]
		known = known && fc.ResourcesKnown
		for _, r := range rest {
			seen[r] = true
		}
		out = append(out, fc)
	}
	return out, len(seen), known
}

// exceptionsOf is a control's active exceptions, by resource.
func exceptionsOf(exc map[string]Exception) []Exception {
	out := make([]Exception, 0, len(exc))
	for _, e := range exc {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Exception) int { return strings.Compare(a.ResourceID, b.ResourceID) })
	return out
}
