package note

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Repo persists notes. PGRepo implements it.
type Repo interface {
	// InsertIfRoom stores n unless the subject already has maxActive unexpired
	// notes at now (ErrTooManyNotes), or n is an agent's and maxAgent unexpired
	// agent notes exist (ErrTooManyAgentNotes). The counts and the insert run
	// under locks, so both caps hold under concurrent adds.
	InsertIfRoom(ctx context.Context, n Note, now time.Time, maxActive, maxAgent int) (Note, error)
	// DeleteExpired removes every note that expired by now and reports how many.
	DeleteExpired(ctx context.Context, now time.Time) (int64, error)
	// ListActive returns the subject's notes that expire after now, newest first.
	ListActive(ctx context.Context, kind, subjectID string, now time.Time) ([]Note, error)
	// Get returns a note whether or not it has expired (ErrNotFound if absent).
	Get(ctx context.Context, id string) (Note, error)
	// Confirm marks an unexpired note confirmed (ErrNotFound if absent or expired).
	Confirm(ctx context.Context, id, by string, now time.Time) (Note, error)
	Delete(ctx context.Context, id string) error
	// ListByRelation lists unexpired rows of one relation, newest first, at most
	// limit; an empty kind or subjectID matches any.
	ListByRelation(ctx context.Context, relation, kind, subjectID string, now time.Time, limit int) ([]Note, error)
	// ListClaims returns the unexpired claims (every relation but note) on the subjects.
	ListClaims(ctx context.Context, subjects []Subject, now time.Time) ([]Note, error)
	// ListRecheckClaims returns up to limit unexpired asset claims of a checked
	// relation whose id sorts after the given one, in id order.
	ListRecheckClaims(ctx context.Context, after string, now time.Time, limit int) ([]Note, error)
	// Checks returns the latest recheck of each claim id that has one.
	Checks(ctx context.Context, ids []string) (map[string]AnchorCheck, error)
	// SaveCheck stores a claim's latest recheck, replacing the previous one.
	SaveCheck(ctx context.Context, c AnchorCheck) error
}

// MaxListRows bounds a listing by relation.
const MaxListRows = 200

// Auditor appends to the insert-only audit trail. *CHAuditRepo implements it.
type Auditor interface {
	RecordAudit(ctx context.Context, e AuditEvent) error
}

type Service struct {
	repo  Repo
	audit Auditor // nil = auditing disabled (unit tests)
	now   func() time.Time
}

func NewService(repo Repo) *Service { return &Service{repo: repo, now: time.Now} }

// WithAudit attaches the audit sink. Every wiring that serves HTTP must set it.
func (s *Service) WithAudit(a Auditor) *Service {
	s.audit = a
	return s
}

// viaAPIKey reports whether the request authenticated with an API key, which
// an agent may hold.
func viaAPIKey(ctx context.Context) bool {
	_, ok := auth.APIKeyFromContext(ctx)
	return ok
}

// Add stores a note. A note from a caller that may be an agent (in.Agent, or
// any request on an API key) is stored proposed and capped at AgentMaxExpiry;
// a person's note is stored confirmed. ErrTooManyNotes when the subject is full,
// ErrTooManyAgentNotes when an agent's note would pass MaxActiveAgentNotes.
func (s *Service) Add(ctx context.Context, in NewNote) (Note, error) {
	in, err := normalize(in)
	if err != nil {
		return Note{}, fmt.Errorf("Add: %w", err)
	}
	now := s.now()
	agent := in.Agent || viaAPIKey(ctx)
	if in.Relation != RelationNote && agent {
		return Note{}, fmt.Errorf("Add: %w", ErrClaimNeedsPerson)
	}
	if err := validateExpiry(now, in.ExpiresAt, agent); err != nil {
		return Note{}, fmt.Errorf("Add: %w", err)
	}
	n := Note{
		SubjectKind: in.SubjectKind, SubjectID: in.SubjectID, Body: in.Body, Author: in.Author,
		AuthorKind: AuthorPerson, Status: StatusConfirmed, ExpiresAt: in.ExpiresAt,
		Relation: in.Relation, Value: in.Value, Audience: in.Audience,
	}
	if n.IsClaim() {
		if n.VerifyBy, err = resolveVerifyBy(now, in.ExpiresAt, in.VerifyBy); err != nil {
			return Note{}, fmt.Errorf("Add: %w", err)
		}
		n.ContentHash = ContentHash(n.SubjectKind, n.SubjectID, n.Relation, n.Value, n.Audience)
	}
	if agent {
		n.AuthorKind, n.Status = AuthorAgent, StatusProposed
	}
	saved, err := s.repo.InsertIfRoom(ctx, n, now, MaxActivePerSubject, MaxActiveAgentNotes)
	if err != nil {
		return Note{}, fmt.Errorf("Add: %w", err)
	}
	s.recordAudit(ctx, AuditActionAdd, saved, in.Author, map[string]any{
		"status": saved.Status, "author_kind": saved.AuthorKind,
		"expires_at": saved.ExpiresAt.UTC().Format(time.RFC3339),
		"relation":   saved.Relation, "content_hash": saved.ContentHash,
	})
	return saved, nil
}

// Confirm records that a person vouches for a note. It does not extend the
// expiry. Confirming an already confirmed note changes nothing. ErrNotFound for
// an unknown or expired note; ErrNeedsPerson on an API key.
func (s *Service) Confirm(ctx context.Context, id, by string) (Note, error) {
	if viaAPIKey(ctx) {
		return Note{}, fmt.Errorf("Confirm: %w", ErrNeedsPerson)
	}
	if !validID(id) {
		return Note{}, fmt.Errorf("Confirm: %w", ErrNotFound)
	}
	now := s.now()
	cur, err := s.repo.Get(ctx, id)
	if err != nil {
		return Note{}, fmt.Errorf("Confirm: %w", err)
	}
	if cur.Expired(now) {
		return Note{}, fmt.Errorf("Confirm: %w", ErrNotFound)
	}
	if cur.Status == StatusConfirmed {
		return cur, nil
	}
	n, err := s.repo.Confirm(ctx, id, by, now)
	if errors.Is(err, ErrNotFound) {
		return s.confirmedMeanwhile(ctx, id, now)
	}
	if err != nil {
		return Note{}, fmt.Errorf("Confirm: %w", err)
	}
	s.recordAudit(ctx, AuditActionConfirm, n, by, map[string]any{"author": n.Author, "author_kind": n.AuthorKind})
	return n, nil
}

// confirmedMeanwhile settles a confirm that updated no row: the note was
// confirmed by someone else, deleted or expired since it was read. A note that
// is now confirmed is returned unchanged and unaudited; anything else is gone.
func (s *Service) confirmedMeanwhile(ctx context.Context, id string, now time.Time) (Note, error) {
	cur, err := s.repo.Get(ctx, id)
	if err != nil {
		return Note{}, fmt.Errorf("Confirm: %w", err)
	}
	if cur.Expired(now) || cur.Status != StatusConfirmed {
		return Note{}, fmt.Errorf("Confirm: %w", ErrNotFound)
	}
	return cur, nil
}

// Delete removes a note, expired or not. ErrNotFound if there is none;
// ErrNeedsPerson on an API key, so the rule holds whatever the router does.
func (s *Service) Delete(ctx context.Context, id, by string) error {
	if viaAPIKey(ctx) {
		return fmt.Errorf("Delete: %w", ErrNeedsPerson)
	}
	if !validID(id) {
		return fmt.Errorf("Delete: %w", ErrNotFound)
	}
	n, err := s.repo.Get(ctx, id)
	if err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	if err := s.repo.Delete(ctx, id); err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	s.recordAudit(ctx, AuditActionDelete, n, by, map[string]any{"author": n.Author, "status": n.Status, "body": n.Body})
	return nil
}

// PurgeExpired deletes the notes that have expired. Reads already skip them;
// this keeps the table, and the agent-note count, from growing without bound.
// Unaudited: no one acted, and each note's add row records its expiry.
func (s *Service) PurgeExpired(ctx context.Context) (int64, error) {
	n, err := s.repo.DeleteExpired(ctx, s.now())
	if err != nil {
		return 0, fmt.Errorf("PurgeExpired: %w", err)
	}
	return n, nil
}

// ListByRelation returns the unexpired rows of one relation, newest first, at
// most MaxListRows, each with how far to rely on it and its latest recheck.
// An empty kind or subjectID matches any. A failed read is an error.
func (s *Service) ListByRelation(ctx context.Context, relation, kind, subjectID string) ([]Evaluated, error) {
	switch {
	case !ValidRelation(relation):
		return nil, fmt.Errorf("ListByRelation: %w", ErrInvalidRelation)
	case kind != "" && !ValidSubjectKind(kind):
		return nil, fmt.Errorf("ListByRelation: %w", ErrInvalidSubjectKind)
	case len(subjectID) > MaxSubjectIDBytes || !validText(subjectID):
		return nil, fmt.Errorf("ListByRelation: %w: subject_id", ErrInvalidText)
	}
	rows, err := s.repo.ListByRelation(ctx, relation, kind, subjectID, s.now(), MaxListRows)
	if err != nil {
		return nil, fmt.Errorf("ListByRelation: %w", err)
	}
	out, err := s.evaluate(ctx, rows)
	if err != nil {
		return nil, fmt.Errorf("ListByRelation: %w", err)
	}
	return out, nil
}

// Evaluate attaches a use label and the latest recheck to a note just read or
// written; a plain note carries neither.
func (s *Service) Evaluate(ctx context.Context, n Note) (Evaluated, error) {
	out, err := s.evaluate(ctx, []Note{n})
	if err != nil {
		return Evaluated{}, fmt.Errorf("Evaluate: %w", err)
	}
	return out[0], nil
}

// evaluate labels each claim in notes with how far to rely on it. A failed
// check read is an error: a claim is never labelled without its recheck.
func (s *Service) evaluate(ctx context.Context, notes []Note) ([]Evaluated, error) {
	var ids []string
	for _, n := range notes {
		if n.IsClaim() {
			ids = append(ids, n.ID)
		}
	}
	checks := map[string]AnchorCheck{}
	if len(ids) > 0 {
		var err error
		if checks, err = s.repo.Checks(ctx, ids); err != nil {
			return nil, fmt.Errorf("checks: %w", err)
		}
	}
	now := s.now()
	out := make([]Evaluated, len(notes))
	for i, n := range notes {
		out[i] = Evaluated{Note: n}
		if !n.IsClaim() {
			continue
		}
		if c, ok := checks[n.ID]; ok {
			out[i].Check = &c
		}
		out[i].Use = Use(n, out[i].Check, now, CheckFreshWithin)
	}
	return out, nil
}

// ClaimsToRecheck returns up to limit unexpired asset claims of a checked
// relation after the given id, in id order, for the recheck job to page through.
func (s *Service) ClaimsToRecheck(ctx context.Context, after string, limit int) ([]Note, error) {
	rows, err := s.repo.ListRecheckClaims(ctx, after, s.now(), limit)
	if err != nil {
		return nil, fmt.Errorf("ClaimsToRecheck: %w", err)
	}
	return rows, nil
}

// Checks returns the latest recheck of each claim id that has one.
func (s *Service) Checks(ctx context.Context, ids []string) (map[string]AnchorCheck, error) {
	out, err := s.repo.Checks(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("Checks: %w", err)
	}
	return out, nil
}

// SaveCheck stores a claim's latest recheck.
func (s *Service) SaveCheck(ctx context.Context, c AnchorCheck) error {
	if err := s.repo.SaveCheck(ctx, c); err != nil {
		return fmt.Errorf("SaveCheck: %w", err)
	}
	return nil
}

// ForSubject returns the subject's unexpired notes, newest first. A failed
// read is an error, never an empty list: no notes and unreadable notes differ.
func (s *Service) ForSubject(ctx context.Context, kind, subjectID string) ([]Note, error) {
	if !ValidSubjectKind(kind) {
		return nil, fmt.Errorf("ForSubject: %w", ErrInvalidSubjectKind)
	}
	if subjectID == "" {
		return nil, fmt.Errorf("ForSubject: %w", ErrMissingSubjectID)
	}
	if len(subjectID) > MaxSubjectIDBytes {
		return nil, fmt.Errorf("ForSubject: %w", ErrSubjectIDTooLong)
	}
	if !validText(subjectID) {
		return nil, fmt.Errorf("ForSubject: %w: subject_id", ErrInvalidText)
	}
	out, err := s.repo.ListActive(ctx, kind, subjectID, s.now())
	if err != nil {
		return nil, fmt.Errorf("ForSubject: %w", err)
	}
	return out, nil
}

// recordAudit appends one row. A failed audit write is logged, never fatal: the
// state change is already committed.
func (s *Service) recordAudit(ctx context.Context, action string, n Note, actor string, details map[string]any) {
	if s.audit == nil {
		return
	}
	if actor == "" {
		actor = AuditActorUnknown
	}
	details["note_id"] = n.ID
	maps.Copy(details, auth.CredentialAuditDetails(ctx))
	encoded := []byte("{}")
	if b, err := json.Marshal(details); err == nil {
		encoded = b
	}
	event := AuditEvent{
		TS: s.now().UTC(), Actor: actor, Action: action,
		TargetType: n.SubjectKind, TargetID: n.SubjectID, Details: string(encoded),
	}
	if err := s.audit.RecordAudit(ctx, event); err != nil {
		log.FromContext(ctx).Error().Err(err).
			Str("actor", actor).Str("audit_action", action).Str("note_id", n.ID).
			Msg("note: AUDIT WRITE FAILED — a note change has no audit row")
	}
}
