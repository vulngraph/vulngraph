package note

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Repo persists notes. PGRepo implements it.
type Repo interface {
	// InsertIfRoom stores n unless the subject already has its cap of unexpired
	// notes at now (ErrTooManyNotes) or claims (ErrTooManyClaims), n is an
	// agent's note and the agent-note cap is reached (ErrTooManyAgentNotes), n is
	// a claim and the claim cap is reached (ErrTooManyClaims), or n is a proposal
	// and a proposal cap is reached (ErrTooManyProposals). The counts and the
	// insert run under locks, so every cap holds under concurrent adds.
	InsertIfRoom(ctx context.Context, n Note, now time.Time, caps Caps) (Note, error)
	// DeleteExpired removes every note that expired by now and reports how many.
	DeleteExpired(ctx context.Context, now time.Time) (int64, error)
	// ListActive returns the subject's notes that expire after now, newest first.
	ListActive(ctx context.Context, kind, subjectID string, now time.Time) ([]Note, error)
	// Get returns a note whether or not it has expired (ErrNotFound if absent).
	Get(ctx context.Context, id string) (Note, error)
	// Confirm marks the unexpired proposed row cur confirmed if its content hash is
	// ifHash, atomically (ErrNotFound if nothing matched), counting a claim against
	// the claim caps (ErrTooManyClaims). A non-nil audience replaces the claim's, with
	// newHash as its new hash; ifHash is the hash that was reviewed.
	Confirm(ctx context.Context, cur Note, by, ifHash string, now time.Time, caps Caps, audience []string, newHash string) (Note, error)
	Delete(ctx context.Context, id string) error
	// ListByRelation lists unexpired rows of one relation, newest first, at most
	// limit; an empty kind or subjectID matches any.
	ListByRelation(ctx context.Context, relation, kind, subjectID string, now time.Time, limit int) ([]Note, error)
	ListRelationPage(ctx context.Context, relation, kind, subjectID string, now time.Time, after *PageCursor, limit int) ([]Note, error)
	// ListClaims returns the unexpired claims (every relation but note) on the
	// subjects. A proposal is returned only when viewer is the credential that made it.
	ListClaims(ctx context.Context, subjects []Subject, now time.Time, viewer string) ([]Note, error)
	// ListProposed returns up to limit unexpired proposals, newest first: the leads read
	// from repo files when fromFile is set, every other proposal when not.
	ListProposed(ctx context.Context, now time.Time, limit int, fromFile bool) ([]Note, error)
	// AddCitation records that credential proposed claim id too, at most MaxCitations of them.
	AddCitation(ctx context.Context, id, credential string) error
	// SetOutcomeVerified stamps a confirmed claim as verified by the fix at
	// fixedAt and moves its verify_by, unless it records that fix or a later one.
	SetOutcomeVerified(ctx context.Context, id string, fixedAt, verifyBy, now time.Time) error
	// ListClaimsPage returns up to limit unexpired claims of any relation, newest
	// first, after the cursor when one is given; an empty kind or subjectID matches any.
	ListClaimsPage(ctx context.Context, kind, subjectID string, now time.Time, after *PageCursor, limit int) ([]Note, error)
	// ListRecheckClaims returns up to limit unexpired asset claims of a checked
	// relation, never-checked first and then least recently checked, leaving out
	// any checked at or after runStarted.
	ListRecheckClaims(ctx context.Context, runStarted, now time.Time, limit int) ([]Note, error)
	// SearchClaims returns up to limit unexpired claims matching the filter, newest first.
	SearchClaims(ctx context.Context, f ClaimFilter, now time.Time, limit int) ([]Note, error)
	// Checks returns the latest recheck of each claim id that has one.
	Checks(ctx context.Context, ids []string) (map[string]AnchorCheck, error)
	// SaveCheck stores a claim's latest recheck, replacing the previous one.
	SaveCheck(ctx context.Context, c AnchorCheck) error

	// ListDeclared returns up to limit unexpired confirmed claims that a person declared or accepted, in
	// subject order; claims read from a repo's file are not among them.
	ListDeclared(ctx context.Context, now time.Time, limit int) ([]Note, error)
	// ListSynced returns every claim, expired ones too, that a repo's context file declared.
	ListSynced(ctx context.Context, repo string) ([]Note, error)
	// ListSyncedRepos returns the repos that have claims read from their files.
	ListSyncedRepos(ctx context.Context) ([]SyncedRepo, error)
	// AddTombstone records that a person deleted a claim a repo's file declares.
	AddTombstone(ctx context.Context, t Tombstone) error
	// ListTombstones returns a repo's tombstones.
	ListTombstones(ctx context.Context, repo string) ([]Tombstone, error)
	// DeleteTombstones removes a repo's tombstones with these keys, or all of them when keys is nil.
	DeleteTombstones(ctx context.Context, repo string, keys []string) error
	// SetIgnored makes the sync stop reading a repo's file, or read it again.
	SetIgnored(ctx context.Context, repo, by string, ignored bool) error
	// ListIgnored returns the repos the sync does not read.
	ListIgnored(ctx context.Context) ([]string, error)
	// InsertSynced stores a claim read from a repo's file. Claims read from files are bounded
	// per file, so they take no part in the caps InsertIfRoom enforces.
	InsertSynced(ctx context.Context, n Note) (Note, error)
	// RenewSynced re-anchors a claim the file still declares, extends its expiry and clears
	// its unread mark. When followAudience is set it also takes audience and contentHash.
	RenewSynced(ctx context.Context, id, anchor string, expiresAt time.Time, followAudience bool, audience []string, contentHash string) error
	// DeleteSynced removes the claims with these ids that were read from a file.
	DeleteSynced(ctx context.Context, ids []string) (int64, error)
	// MarkSyncedUnread stamps every claim of a repo's file as not readable since now.
	MarkSyncedUnread(ctx context.Context, repo string, now time.Time) (int64, error)
}

// MaxListRows bounds a listing by relation.
const MaxListRows = 200

// Auditor appends to the insert-only audit trail. *CHAuditRepo implements it.
type Auditor interface {
	RecordAudit(ctx context.Context, e AuditEvent) error
}

type Service struct {
	repo        Repo
	audit       Auditor           // nil = auditing disabled (unit tests)
	attribution AttributionSource // nil = no suggestions
	accounts    AssetAccounts     // nil = a scoped search sees no asset claims
	evidence    EvidenceSource    // nil = proposals are refused
	gapStore    GapStore          // nil = gaps are not listed
	now         func() time.Time
	// maxCandidates overrides how many claims a search reads (tests); 0 = MaxActiveClaims.
	maxCandidates int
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
	saved, err := s.repo.InsertIfRoom(ctx, n, now, DefaultCaps())
	if err != nil {
		return Note{}, fmt.Errorf("Add: %w", err)
	}
	details := map[string]any{
		"status": saved.Status, "author_kind": saved.AuthorKind,
		"expires_at": saved.ExpiresAt.UTC().Format(time.RFC3339),
	}
	maps.Copy(details, claimAuditDetails(saved))
	s.recordAudit(ctx, AuditActionAdd, saved, in.Author, details)
	return saved, nil
}

// claimAuditDetails is what the audit trail keeps of a claim, on add and on
// delete: enough to reconstruct what was declared and who could see it. A plain
// note adds nothing.
func claimAuditDetails(n Note) map[string]any {
	if !n.IsClaim() {
		return nil
	}
	d := map[string]any{
		"relation": n.Relation, "subject_kind": n.SubjectKind, "subject_id": n.SubjectID,
		"value": n.Value, "audience": n.Audience, "content_hash": n.ContentHash,
	}
	if n.Origin != "" {
		d["origin"], d["origin_ref"], d["anchor"] = n.Origin, n.OriginRef, n.Anchor
	}
	if !n.VerifyBy.IsZero() {
		d["verify_by"] = n.VerifyBy.UTC().Format(time.RFC3339)
	}
	if len(n.Evidence) > 0 {
		d["evidence"] = n.Evidence
	}
	if n.Proposer.CredentialID != "" {
		d["proposer"] = map[string]any{
			"credential_id": n.Proposer.CredentialID, "credential_name": n.Proposer.CredentialName, "user_id": n.Proposer.UserID,
		}
	}
	if n.Body != "" {
		d["proposal_note"] = n.Body
	}
	if !n.ConfirmedAt.IsZero() {
		d["confirmed_by"] = n.ConfirmedBy
		d["confirmed_at"] = n.ConfirmedAt.UTC().Format(time.RFC3339)
	}
	return d
}

// Confirm records that a person vouches for a note, or accepts a proposed claim.
// It does not extend the expiry. Confirming an already confirmed note changes
// nothing. A claim is accepted by the content hash that was reviewed (ifHash,
// ErrIfHashRequired and ErrHashMismatch), and never by the person who owns the
// credential that proposed it (ErrOwnProposal). ErrNotFound for an unknown or
// expired note; ErrNeedsPerson on an API key.
func (s *Service) Confirm(ctx context.Context, id, by, ifHash string) (Note, error) {
	return s.Accept(ctx, id, by, ifHash, nil)
}

// Accept is Confirm with the audience the reviewer chose for a claim. A nil
// audience keeps the claim's own; an empty one lets only unlimited callers see it.
// Only a claim takes one, and the content hash it is accepted by is the one
// reviewed, before the audience changed it.
func (s *Service) Accept(ctx context.Context, id, by, ifHash string, audience []string) (Note, error) {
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
	if err := checkAcceptance(ctx, cur, ifHash); err != nil {
		return Note{}, fmt.Errorf("Confirm: %w", err)
	}
	var hash string
	if audience != nil {
		if !cur.IsClaim() {
			return Note{}, fmt.Errorf("Confirm: %w", claimErr("audience applies to a claim"))
		}
		var err error
		if audience, err = normalizeAudience(audience); err != nil {
			return Note{}, fmt.Errorf("Confirm: %w", err)
		}
		hash = ContentHash(cur.SubjectKind, cur.SubjectID, cur.Relation, cur.Value, audience)
	}
	n, err := s.repo.Confirm(ctx, cur, by, ifHash, now, DefaultCaps(), audience, hash)
	if errors.Is(err, ErrNotFound) {
		return s.confirmedMeanwhile(ctx, id, now)
	}
	if err != nil {
		return Note{}, fmt.Errorf("Confirm: %w", err)
	}
	details := map[string]any{"author": n.Author, "author_kind": n.AuthorKind}
	maps.Copy(details, claimAuditDetails(n))
	s.recordAudit(ctx, AuditActionConfirm, n, by, details)
	return n, nil
}

// checkAcceptance refuses to accept a claim the person did not review, or one
// they cannot be told apart from the proposer of. The hash is recomputed from the
// stored fields, so it must name what the row declares now. Acceptance fails
// closed: with no identified reviewer, a synthetic BYPASS_AUTH admin, or a
// proposal that does not say whose credential made it, nobody can be shown not to
// be the proposer. A claim read from a repo's file has no proposer to be. The proposer's owner is matched by user id and by the owner's
// email kept on the proposal, so an account re-created under the same email
// cannot accept its old proposals. A plain note needs none of this.
func checkAcceptance(ctx context.Context, cur Note, ifHash string) error {
	if !cur.IsClaim() {
		return nil
	}
	switch {
	case ifHash == "":
		return ErrIfHashRequired
	case ifHash != ContentHash(cur.SubjectKind, cur.SubjectID, cur.Relation, cur.Value, cur.Audience) || ifHash != cur.ContentHash:
		return ErrHashMismatch
	}
	u, ok := auth.UserFromContext(ctx)
	if !ok || u.ID == "" || auth.BypassFromContext(ctx) || (cur.Proposer.UserID == "" && cur.Origin == "") {
		return ErrReviewerUnidentified
	}
	owner := strings.TrimPrefix(cur.Author, "mcp:")
	if u.ID == cur.Proposer.UserID || (u.Email != "" && strings.EqualFold(u.Email, owner)) {
		return ErrOwnProposal
	}
	return nil
}

// confirmedMeanwhile settles a confirm that updated no row: the note was
// confirmed by someone else, deleted or expired since it was read. A note that
// is now confirmed is returned unchanged and unaudited; anything else is gone.
func (s *Service) confirmedMeanwhile(ctx context.Context, id string, now time.Time) (Note, error) {
	cur, err := s.repo.Get(ctx, id)
	if err != nil {
		return Note{}, fmt.Errorf("Confirm: %w", err)
	}
	switch {
	case cur.Expired(now):
		return Note{}, fmt.Errorf("Confirm: %w", ErrNotFound)
	case cur.Status != StatusConfirmed:
		// Still waiting, so it was the hash that did not match: the row is not the one reviewed.
		return Note{}, fmt.Errorf("Confirm: %w", ErrHashMismatch)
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
	if n.Origin != "" {
		// The file still says it: remember that a person said no, or the next read puts it back.
		t := Tombstone{OriginRef: n.OriginRef, OriginRefID: n.OriginRefID, SyncKey: syncKey(n), Anchor: n.Anchor}
		if err := s.repo.AddTombstone(ctx, t); err != nil {
			return fmt.Errorf("Delete: tombstone: %w", err)
		}
	}
	if err := s.repo.Delete(ctx, id); err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	details := map[string]any{"author": n.Author, "status": n.Status, "body": n.Body}
	maps.Copy(details, claimAuditDetails(n))
	s.recordAudit(ctx, AuditActionDelete, n, by, details)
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
	if s.gapStore != nil {
		if _, err := s.gapStore.DeleteGapsBefore(ctx, s.now().Add(-gapRetention)); err != nil {
			return n, fmt.Errorf("PurgeExpired: gaps: %w", err)
		}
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
		return nil, fmt.Errorf("ListByRelation: %w", SubjectKindError{Valid: claimReadSubjectKinds})
	case len(subjectID) > MaxSubjectIDBytes || !validText(subjectID):
		return nil, fmt.Errorf("ListByRelation: %w: subject_id", ErrInvalidText)
	}
	rows, err := s.repo.ListByRelation(ctx, relation, kind, subjectID, s.now(), MaxListRows)
	if err != nil {
		return nil, fmt.Errorf("ListByRelation: %w", err)
	}
	rows = declaredOnly(rows)
	out, err := s.evaluate(ctx, rows)
	if err != nil {
		return nil, fmt.Errorf("ListByRelation: %w", err)
	}
	return out, nil
}

// ListRelationPage lists a page of one relation in descending creation order.
func (s *Service) ListRelationPage(ctx context.Context, relation, kind, subjectID, cursor string, limit int) ([]Evaluated, string, error) {
	switch {
	case !ValidRelation(relation):
		return nil, "", fmt.Errorf("ListRelationPage: %w", ErrInvalidRelation)
	case kind != "" && !ValidSubjectKind(kind):
		return nil, "", fmt.Errorf("ListRelationPage: %w", SubjectKindError{Valid: claimReadSubjectKinds})
	case len(subjectID) > MaxSubjectIDBytes || !validText(subjectID):
		return nil, "", fmt.Errorf("ListRelationPage: %w: subject_id", ErrInvalidText)
	case limit < 1 || limit > MaxListRows:
		return nil, "", fmt.Errorf("ListRelationPage: %w", ErrInvalidLimit)
	}
	var after *PageCursor
	if cursor != "" {
		c, err := DecodeCursor(cursor)
		if err != nil {
			return nil, "", fmt.Errorf("ListRelationPage: %w", err)
		}
		after = &c
	}
	rows, err := s.repo.ListRelationPage(ctx, relation, kind, subjectID, s.now(), after, limit+1)
	if err != nil {
		return nil, "", fmt.Errorf("ListRelationPage: %w", err)
	}
	rows = declaredOnly(rows)
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = PageCursor{CreatedAt: rows[limit-1].CreatedAt, ID: rows[limit-1].ID}.Encode()
	}
	out, err := s.evaluate(ctx, rows)
	if err != nil {
		return nil, "", fmt.Errorf("ListRelationPage: %w", err)
	}
	return out, next, nil
}

// ListClaims returns a page of unexpired declared claims of every relation, newest
// first, with how far to rely on each and its latest recheck. kind and
// subjectID narrow it when set; cursor is the next value of the previous page
// ("" for the first); limit is 1 to MaxListRows. The returned cursor is "" on
// the last page.
func (s *Service) ListClaims(ctx context.Context, kind, subjectID, cursor string, limit int) ([]Evaluated, string, error) {
	switch {
	case kind != "" && !ValidSubjectKind(kind):
		return nil, "", fmt.Errorf("ListClaims: %w", SubjectKindError{Valid: claimReadSubjectKinds})
	case len(subjectID) > MaxSubjectIDBytes || !validText(subjectID):
		return nil, "", fmt.Errorf("ListClaims: %w: subject_id", ErrInvalidText)
	case limit < 1 || limit > MaxListRows:
		return nil, "", fmt.Errorf("ListClaims: %w", ErrInvalidLimit)
	}
	var after *PageCursor
	if cursor != "" {
		c, err := DecodeCursor(cursor)
		if err != nil {
			return nil, "", fmt.Errorf("ListClaims: %w", err)
		}
		after = &c
	}
	rows, err := s.repo.ListClaimsPage(ctx, kind, subjectID, s.now(), after, limit+1)
	if err != nil {
		return nil, "", fmt.Errorf("ListClaims: %w", err)
	}
	rows = declaredOnly(rows)
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = PageCursor{CreatedAt: rows[limit-1].CreatedAt, ID: rows[limit-1].ID}.Encode()
	}
	out, err := s.evaluate(ctx, rows)
	if err != nil {
		return nil, "", fmt.Errorf("ListClaims: %w", err)
	}
	return out, next, nil
}

// declaredOnly drops an agent's proposals, which a listing of declared claims
// never shows (the storage query leaves them out too).
func declaredOnly(rows []Note) []Note {
	out := rows[:0:0]
	for _, n := range rows {
		if !n.IsClaim() || n.Status != StatusProposed {
			out = append(out, n)
		}
	}
	return out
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
// relation, never-checked first and then least recently checked, leaving out
// any checked at or after runStarted. A run that saves each check before it
// asks again therefore reaches every claim once, and the next run starts with
// the ones this one left.
func (s *Service) ClaimsToRecheck(ctx context.Context, runStarted time.Time, limit int) ([]Note, error) {
	rows, err := s.repo.ListRecheckClaims(ctx, runStarted, s.now(), limit)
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
	if !ValidNoteSubjectKind(kind) {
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
