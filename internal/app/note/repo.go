package note

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// PGRepo implements Repo on Postgres.
type PGRepo struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool, q: sqlcgen.New(pool)} }

// InsertIfRoom takes a per-subject advisory lock for the transaction, so
// concurrent adds on one subject count and insert one at a time. Without it,
// READ COMMITTED lets every concurrent insert see the same count. An agent's
// note first takes the agent-notes lock, and a claim the claims lock, for the
// same reason across subjects; no row is both, so the lock orders cannot deadlock.
func (r *PGRepo) InsertIfRoom(ctx context.Context, n Note, now time.Time, caps Caps) (Note, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Note{}, fmt.Errorf("InsertIfRoom: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful commit

	q := r.q.WithTx(tx)
	kind, perSubject, err := r.lockAndCount(ctx, q, n, now, caps)
	if err != nil {
		return Note{}, err
	}
	if err := q.LockNoteSubject(ctx, sqlcgen.LockNoteSubjectParams{SubjectKind: n.SubjectKind, SubjectID: n.SubjectID}); err != nil {
		return Note{}, fmt.Errorf("InsertIfRoom: lock: %w", err)
	}
	value, audience := []byte(n.Value), n.Audience
	if len(value) == 0 {
		value = []byte("{}")
	}
	if audience == nil {
		audience = []string{}
	}
	evidence, err := json.Marshal(nonNilEvidence(n.Evidence))
	if err != nil {
		return Note{}, fmt.Errorf("InsertIfRoom: evidence: %w", err)
	}
	row, err := q.InsertNoteIfRoom(ctx, sqlcgen.InsertNoteIfRoomParams{
		SubjectKind: n.SubjectKind, SubjectID: n.SubjectID, Body: n.Body,
		Author: n.Author, AuthorKind: n.AuthorKind, Status: n.Status,
		ExpiresAt: n.ExpiresAt, Now: now, MaxActive: int64(perSubject), CapKind: kind,
		Relation: n.Relation, Value: value, Audience: audience,
		VerifyBy:    pgtype.Timestamptz{Time: n.VerifyBy, Valid: !n.VerifyBy.IsZero()},
		ContentHash: n.ContentHash, Evidence: evidence, ProposerCredential: n.Proposer.CredentialID,
		ProposerCredentialName: n.Proposer.CredentialName, ProposerUserID: n.Proposer.UserID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Note{}, errNoRoom(kind)
		}
		return Note{}, fmt.Errorf("InsertIfRoom: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Note{}, fmt.Errorf("InsertIfRoom: commit: %w", err)
	}
	return toNote(row), nil
}

// Which cap a row is counted against.
const (
	capNote     = "note"
	capClaim    = "claim"
	capProposal = "proposal"
)

// lockAndCount takes the cross-subject locks the row needs, in a fixed order,
// checks the cross-subject caps, and returns the kind of cap and the
// per-subject limit that apply to it. A proposal, a declared claim and an agent's
// plain note each lock apart, so none of them can fill another's room.
func (r *PGRepo) lockAndCount(ctx context.Context, q *sqlcgen.Queries, n Note, now time.Time, caps Caps) (string, int, error) {
	switch {
	case n.IsClaim() && n.Status == StatusProposed:
		if err := q.LockProposals(ctx); err != nil {
			return "", 0, fmt.Errorf("InsertIfRoom: proposals lock: %w", err)
		}
		total, err := q.CountActiveProposals(ctx, now)
		if err != nil {
			return "", 0, fmt.Errorf("InsertIfRoom: count proposals: %w", err)
		}
		byCredential, err := q.CountActiveProposalsByCredential(ctx, sqlcgen.CountActiveProposalsByCredentialParams{
			Credential: n.Proposer.CredentialID, Now: now,
		})
		if err != nil {
			return "", 0, fmt.Errorf("InsertIfRoom: count credential proposals: %w", err)
		}
		if total >= int64(caps.Proposals) || byCredential >= int64(caps.CredentialProposals) {
			return "", 0, ErrTooManyProposals
		}
		return capProposal, caps.PerSubjectProposals, nil
	case n.IsClaim():
		if err := q.LockClaims(ctx); err != nil {
			return "", 0, fmt.Errorf("InsertIfRoom: claims lock: %w", err)
		}
		active, err := q.CountActiveClaims(ctx, now)
		if err != nil {
			return "", 0, fmt.Errorf("InsertIfRoom: count claims: %w", err)
		}
		if active >= int64(caps.Claims) {
			return "", 0, ErrTooManyClaims
		}
		return capClaim, caps.PerSubjectClaims, nil
	}
	if n.AuthorKind == AuthorAgent {
		if err := q.LockAgentNotes(ctx); err != nil {
			return "", 0, fmt.Errorf("InsertIfRoom: agent lock: %w", err)
		}
		active, err := q.CountActiveAgentNotes(ctx, now)
		if err != nil {
			return "", 0, fmt.Errorf("InsertIfRoom: count agent notes: %w", err)
		}
		if active >= int64(caps.AgentNotes) {
			return "", 0, ErrTooManyAgentNotes
		}
	}
	return capNote, caps.PerSubject, nil
}

func errNoRoom(kind string) error {
	switch kind {
	case capProposal:
		return ErrTooManyProposals
	case capClaim:
		return ErrTooManyClaims
	}
	return ErrTooManyNotes
}

func nonNilEvidence(e []Evidence) []Evidence {
	if e == nil {
		return []Evidence{}
	}
	return e
}

func (r *PGRepo) ListActive(ctx context.Context, kind, subjectID string, now time.Time) ([]Note, error) {
	rows, err := r.q.ListActiveNotes(ctx, sqlcgen.ListActiveNotesParams{
		SubjectKind: kind, SubjectID: subjectID, ExpiresAt: now,
	})
	if err != nil {
		return nil, fmt.Errorf("ListActive: %w", err)
	}
	return toNotes(rows), nil
}

// ListByRelation lists unexpired rows of one relation, newest first, at most
// limit; an empty kind or subjectID matches any.
func (r *PGRepo) ListByRelation(ctx context.Context, relation, kind, subjectID string, now time.Time, limit int) ([]Note, error) {
	rows, err := r.q.ListActiveByRelation(ctx, sqlcgen.ListActiveByRelationParams{
		Relation: relation, SubjectKind: kind, SubjectID: subjectID, Now: now, MaxRows: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("ListByRelation: %w", err)
	}
	return toNotes(rows), nil
}

// ListRelationPage reads one relation after an optional cursor.
func (r *PGRepo) ListRelationPage(ctx context.Context, relation, kind, subjectID string, now time.Time, after *PageCursor, limit int) ([]Note, error) {
	p := sqlcgen.ListActiveRelationPageParams{Relation: relation, SubjectKind: kind, SubjectID: subjectID, Now: now, MaxRows: int32(limit)}
	if after != nil {
		p.CursorTs = pgtype.Timestamptz{Time: after.CreatedAt, Valid: true}
		if err := p.CursorID.Scan(after.ID); err != nil {
			return nil, fmt.Errorf("ListRelationPage: %w", ErrInvalidCursor)
		}
	}
	rows, err := r.q.ListActiveRelationPage(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("ListRelationPage: %w", err)
	}
	return toNotes(rows), nil
}

// ListClaims returns the unexpired claims (every relation but note) on the subjects.
func (r *PGRepo) ListClaims(ctx context.Context, subjects []Subject, now time.Time, viewer string) ([]Note, error) {
	kinds, ids := make([]string, len(subjects)), make([]string, len(subjects))
	for i, s := range subjects {
		kinds[i], ids[i] = s.Kind, s.ID
	}
	// The two ANY filters use notes_subject_idx and may return a kind/id pair
	// that was not asked for (an asset id equal to an account id); drop those.
	rows, err := r.q.ListActiveClaimsForSubjects(ctx, sqlcgen.ListActiveClaimsForSubjectsParams{Now: now, Kinds: kinds, Ids: ids, Viewer: viewer})
	if err != nil {
		return nil, fmt.Errorf("ListClaims: %w", err)
	}
	var out []Note
	for _, row := range rows {
		if slices.Contains(subjects, Subject{Kind: row.SubjectKind, ID: row.SubjectID}) {
			out = append(out, toNote(row))
		}
	}
	return out, nil
}

// ListClaimsPage returns up to limit unexpired claims of any relation, newest
// first, after the cursor when one is given. An empty kind or subjectID matches any.
func (r *PGRepo) ListClaimsPage(ctx context.Context, kind, subjectID string, now time.Time, after *PageCursor, limit int) ([]Note, error) {
	p := sqlcgen.ListActiveClaimsPageParams{SubjectKind: kind, SubjectID: subjectID, Now: now, MaxRows: int32(limit)}
	if after != nil {
		p.CursorTs = pgtype.Timestamptz{Time: after.CreatedAt, Valid: true}
		if err := p.CursorID.Scan(after.ID); err != nil {
			return nil, fmt.Errorf("ListClaimsPage: %w", ErrInvalidCursor)
		}
	}
	rows, err := r.q.ListActiveClaimsPage(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("ListClaimsPage: %w", err)
	}
	return toNotes(rows), nil
}

// SearchClaims returns up to limit unexpired claims matching the filter, newest first.
func (r *PGRepo) SearchClaims(ctx context.Context, f ClaimFilter, now time.Time, limit int) ([]Note, error) {
	rows, err := r.q.SearchActiveClaims(ctx, sqlcgen.SearchActiveClaimsParams{
		Relations: nonNil(f.Relations), SubjectKinds: nonNil(f.SubjectKinds), SubjectID: f.SubjectID,
		SearchText: f.Text, Now: now, MaxRows: int32(limit),
		Scoped: f.Scoped, AudienceAny: nonNil(f.AudienceAny), ScopeAccounts: nonNil(f.ScopeAccounts), Viewer: f.Viewer,
	})
	if err != nil {
		return nil, fmt.Errorf("SearchClaims: %w", err)
	}
	return toNotes(rows), nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ListProposed returns up to limit unexpired proposals, newest first: the leads read from
// repo files when fromFile is set, every other proposal when not.
func (r *PGRepo) ListProposed(ctx context.Context, now time.Time, limit int, fromFile bool) ([]Note, error) {
	rows, err := r.q.ListProposedClaims(ctx, sqlcgen.ListProposedClaimsParams{Now: now, MaxRows: int32(limit), FromFile: fromFile})
	if err != nil {
		return nil, fmt.Errorf("ListProposed: %w", err)
	}
	return toNotes(rows), nil
}

// AddCitation records that the credential proposed claim id too. A credential
// that made the claim, already cited it, or would pass MaxCitations changes nothing.
func (r *PGRepo) AddCitation(ctx context.Context, id, credential string) error {
	if _, err := r.q.AddNoteCitation(ctx, sqlcgen.AddNoteCitationParams{ID: id, Credential: credential}); err != nil {
		return fmt.Errorf("AddCitation: %w", err)
	}
	return nil
}

// SetOutcomeVerified stamps a confirmed claim as verified by the fix at fixedAt
// and sets its verify_by, unless it already records that fix or a later one.
func (r *PGRepo) SetOutcomeVerified(ctx context.Context, id string, fixedAt, verifyBy, now time.Time) error {
	if _, err := r.q.SetOutcomeVerified(ctx, sqlcgen.SetOutcomeVerifiedParams{ID: id, FixedAt: fixedAt, VerifyBy: verifyBy, Now: now}); err != nil {
		return fmt.Errorf("SetOutcomeVerified: %w", err)
	}
	return nil
}

// ListRecheckClaims returns up to limit unexpired asset claims of a checked
// relation, never-checked first and then least recently checked, leaving out
// any checked at or after runStarted.
func (r *PGRepo) ListRecheckClaims(ctx context.Context, runStarted, now time.Time, limit int) ([]Note, error) {
	rows, err := r.q.ListClaimsForRecheck(ctx, sqlcgen.ListClaimsForRecheckParams{
		Relations: checkedRelations, Now: now, RunStarted: runStarted, MaxRows: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("ListRecheckClaims: %w", err)
	}
	return toNotes(rows), nil
}

// Checks returns the latest recheck of each claim id that has one.
func (r *PGRepo) Checks(ctx context.Context, ids []string) (map[string]AnchorCheck, error) {
	rows, err := r.q.ListAnchorChecks(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("Checks: %w", err)
	}
	out := make(map[string]AnchorCheck, len(rows))
	for _, row := range rows {
		out[row.NoteID] = AnchorCheck{
			NoteID: row.NoteID, State: row.State, Reason: row.Reason,
			CheckedAt: row.CheckedAt, ChangedAt: row.ChangedAt.Time,
		}
	}
	return out, nil
}

// SaveCheck stores a claim's latest recheck, replacing the previous one.
func (r *PGRepo) SaveCheck(ctx context.Context, c AnchorCheck) error {
	err := r.q.UpsertAnchorCheck(ctx, sqlcgen.UpsertAnchorCheckParams{
		NoteID: c.NoteID, State: c.State, Reason: c.Reason, CheckedAt: c.CheckedAt,
		ChangedAt: pgtype.Timestamptz{Time: c.ChangedAt, Valid: !c.ChangedAt.IsZero()},
	})
	if err != nil {
		return fmt.Errorf("SaveCheck: %w", err)
	}
	return nil
}

func (r *PGRepo) Get(ctx context.Context, id string) (Note, error) {
	row, err := r.q.GetNote(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Note{}, ErrNotFound
		}
		return Note{}, fmt.Errorf("Get: %w", err)
	}
	return toNote(row), nil
}

// Confirm marks the unexpired proposed row confirmed when its content hash is
// ifHash, in one statement, so a row that changed or was decided meanwhile is
// never accepted: ErrNotFound when nothing matched. Accepting a claim is
// counted against the claim caps under the same lock a declared claim takes
// (ErrTooManyClaims).
func (r *PGRepo) Confirm(ctx context.Context, cur Note, by, ifHash string, now time.Time, caps Caps, audience []string, newHash string) (Note, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Note{}, fmt.Errorf("Confirm: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful commit
	q := r.q.WithTx(tx)
	if cur.IsClaim() {
		if err := checkClaimRoom(ctx, q, cur, now, caps); err != nil {
			return Note{}, err
		}
	}
	p := sqlcgen.ConfirmNoteParams{ID: cur.ID, ConfirmedBy: by, Now: now, IfHash: ifHash, Audience: audience}
	if newHash != "" {
		p.ContentHash = pgtype.Text{String: newHash, Valid: true}
	}
	row, err := q.ConfirmNote(ctx, p)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Note{}, ErrNotFound
		}
		return Note{}, fmt.Errorf("Confirm: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Note{}, fmt.Errorf("Confirm: commit: %w", err)
	}
	return toNote(row), nil
}

// checkClaimRoom takes the claims lock and refuses a claim that would pass the
// total or the subject's cap of declared claims.
func checkClaimRoom(ctx context.Context, q *sqlcgen.Queries, n Note, now time.Time, caps Caps) error {
	if err := q.LockClaims(ctx); err != nil {
		return fmt.Errorf("Confirm: claims lock: %w", err)
	}
	if err := q.LockNoteSubject(ctx, sqlcgen.LockNoteSubjectParams{SubjectKind: n.SubjectKind, SubjectID: n.SubjectID}); err != nil {
		return fmt.Errorf("Confirm: lock: %w", err)
	}
	total, err := q.CountActiveClaims(ctx, now)
	if err != nil {
		return fmt.Errorf("Confirm: count claims: %w", err)
	}
	onSubject, err := q.CountActiveClaimsOnSubject(ctx, sqlcgen.CountActiveClaimsOnSubjectParams{SubjectKind: n.SubjectKind, SubjectID: n.SubjectID, Now: now})
	if err != nil {
		return fmt.Errorf("Confirm: count subject claims: %w", err)
	}
	if total >= int64(caps.Claims) || onSubject >= int64(caps.PerSubjectClaims) {
		return ErrTooManyClaims
	}
	return nil
}

func (r *PGRepo) Delete(ctx context.Context, id string) error {
	n, err := r.q.DeleteNote(ctx, id)
	if err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteExpired removes every note that expired by now.
func (r *PGRepo) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	n, err := r.q.DeleteExpiredNotes(ctx, now)
	if err != nil {
		return 0, fmt.Errorf("DeleteExpired: %w", err)
	}
	return n, nil
}

// insertAudit appends to the shared audit trail. Same table and column order as
// respond's decision trail — one table, one shape.
const insertAudit = `INSERT INTO audit_events (id, ts, actor, action, target_type, target_id, details)`

const auditWriteTimeout = 5 * time.Second

// CHAuditRepo persists note audit events in ClickHouse. Note state lives in
// Postgres; the audit trail lives with every other audit row.
type CHAuditRepo struct {
	ch *db.CH
}

func NewCHAuditRepo(ch *db.CH) *CHAuditRepo { return &CHAuditRepo{ch: ch} }

// RecordAudit appends one audit event.
func (r *CHAuditRepo) RecordAudit(ctx context.Context, e AuditEvent) error {
	id := dbutil.DeterministicID(e.TargetID, e.Action, e.Actor, e.TS.Format(time.RFC3339Nano), e.Details)

	// Bounded independently of the caller: the state change is already committed
	// to Postgres, so a cancelled request must not drop the audit row.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()

	err := r.ch.Batch(writeCtx, insertAudit, func(b driver.Batch) error {
		return b.Append(id, e.TS, e.Actor, e.Action, e.TargetType, e.TargetID, e.Details)
	})
	if err != nil {
		return fmt.Errorf("RecordAudit: %w", err)
	}
	return nil
}

func toNotes(rows []sqlcgen.Note) []Note {
	out := make([]Note, len(rows))
	for i, row := range rows {
		out[i] = toNote(row)
	}
	return out
}

func toNote(row sqlcgen.Note) Note {
	var evidence []Evidence
	// A row that does not decode shows no evidence rather than failing a read; a
	// proposal without evidence cannot have been stored.
	_ = json.Unmarshal(row.Evidence, &evidence)
	return Note{
		Evidence: evidence, Citations: row.Citations, VerifiedByOutcomeAt: row.VerifiedByOutcomeAt.Time,
		Proposer: Proposer{CredentialID: row.ProposerCredential, CredentialName: row.ProposerCredentialName, UserID: row.ProposerUserID},
		Relation: row.Relation, Value: row.Value, Audience: row.Audience,
		// NULL verify_by = none → zero time.
		VerifyBy: row.VerifyBy.Time, ContentHash: row.ContentHash,
		ID: row.ID, SubjectKind: row.SubjectKind, SubjectID: row.SubjectID, Body: row.Body,
		Author: row.Author, AuthorKind: row.AuthorKind, Status: row.Status,
		CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt,
		ConfirmedBy: row.ConfirmedBy,
		// NULL confirmed_at = never confirmed → zero time.
		ConfirmedAt: row.ConfirmedAt.Time,
		Origin:      row.Origin, OriginRef: row.OriginRef, OriginRefID: row.OriginRefID, OriginName: row.OriginName, Anchor: row.Anchor, SourceUnreadAt: row.SourceUnreadAt.Time,
	}
}

// RecordGap counts one lookup on the UTC day of at, keeping at most
// MaxGapCredentials distinct credentials for the subject and day.
func (r *PGRepo) RecordGap(ctx context.Context, at time.Time, g Gap) error {
	err := r.q.UpsertKnowledgeGap(ctx, sqlcgen.UpsertKnowledgeGapParams{
		Day: pgtype.Date{Time: at.UTC().Truncate(24 * time.Hour), Valid: true}, SubjectKind: g.SubjectKind, SubjectID: g.SubjectID,
		Account: g.Account, Credential: g.Credential, MaxCredentials: MaxGapCredentials,
	})
	if err != nil {
		return fmt.Errorf("RecordGap: %w", err)
	}
	return nil
}

// TopGaps returns the subjects looked up since `since` by at least
// minCredentials distinct credentials, most looked up first.
func (r *PGRepo) TopGaps(ctx context.Context, since time.Time, minCredentials, limit int) ([]GapRow, error) {
	rows, err := r.q.TopKnowledgeGaps(ctx, sqlcgen.TopKnowledgeGapsParams{
		Since: pgtype.Date{Time: since.UTC(), Valid: true}, MinCredentials: int64(minCredentials), MaxRows: int32(limit), MaxCredentials: MaxGapCredentials,
	})
	if err != nil {
		return nil, fmt.Errorf("TopGaps: %w", err)
	}
	out := make([]GapRow, len(rows))
	for i, row := range rows {
		out[i] = GapRow{SubjectKind: row.SubjectKind, SubjectID: row.SubjectID, Account: row.Account, Lookups: int(row.Lookups), Credentials: int(row.Credentials), CredentialsAtLeast: row.CredentialsAtLeast}
	}
	return out, nil
}

// DeleteGapsBefore removes the days before `before`.
func (r *PGRepo) DeleteGapsBefore(ctx context.Context, before time.Time) (int64, error) {
	n, err := r.q.DeleteKnowledgeGapsBefore(ctx, pgtype.Date{Time: before.UTC(), Valid: true})
	if err != nil {
		return 0, fmt.Errorf("DeleteGapsBefore: %w", err)
	}
	return n, nil
}

// ListDeclared returns up to limit unexpired confirmed claims that a person declared or accepted.
func (r *PGRepo) ListDeclared(ctx context.Context, now time.Time, limit int) ([]Note, error) {
	rows, err := r.q.ListDeclaredClaims(ctx, sqlcgen.ListDeclaredClaimsParams{Now: now, MaxRows: int32(limit)})
	if err != nil {
		return nil, fmt.Errorf("ListDeclared: %w", err)
	}
	return toNotes(rows), nil
}

// ListSynced returns every claim, expired ones too, that a repo's context file declared.
func (r *PGRepo) ListSynced(ctx context.Context, repo string) ([]Note, error) {
	rows, err := r.q.ListSyncedClaims(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("ListSynced: %w", err)
	}
	return toNotes(rows), nil
}

// ListSyncedRepos returns the repos that have claims read from their files.
func (r *PGRepo) ListSyncedRepos(ctx context.Context) ([]SyncedRepo, error) {
	rows, err := r.q.ListSyncedRepos(ctx)
	if err != nil {
		return nil, fmt.Errorf("ListSyncedRepos: %w", err)
	}
	out := make([]SyncedRepo, len(rows))
	for i, row := range rows {
		out[i] = SyncedRepo{Ref: row.OriginRef, Name: row.OriginName, ID: row.OriginRefID}
	}
	return out, nil
}

// AddTombstone records that a person deleted a claim a repo's file declares.
func (r *PGRepo) AddTombstone(ctx context.Context, t Tombstone) error {
	err := r.q.UpsertSyncTombstone(ctx, sqlcgen.UpsertSyncTombstoneParams{OriginRef: t.OriginRef, OriginRefID: t.OriginRefID, SyncKey: t.SyncKey, Anchor: t.Anchor})
	if err != nil {
		return fmt.Errorf("AddTombstone: %w", err)
	}
	return nil
}

// ListTombstones returns a repo's tombstones.
func (r *PGRepo) ListTombstones(ctx context.Context, repo string) ([]Tombstone, error) {
	rows, err := r.q.ListSyncTombstones(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("ListTombstones: %w", err)
	}
	out := make([]Tombstone, len(rows))
	for i, row := range rows {
		out[i] = Tombstone{OriginRef: row.OriginRef, OriginRefID: row.OriginRefID, SyncKey: row.SyncKey, Anchor: row.Anchor}
	}
	return out, nil
}

// DeleteTombstones removes a repo's tombstones with these keys, or all of them when keys is nil.
func (r *PGRepo) DeleteTombstones(ctx context.Context, repo string, keys []string) error {
	err := r.q.DeleteSyncTombstones(ctx, sqlcgen.DeleteSyncTombstonesParams{OriginRef: repo, Every: keys == nil, Keys: nonNil(keys)})
	if err != nil {
		return fmt.Errorf("DeleteTombstones: %w", err)
	}
	return nil
}

// SetIgnored makes the sync stop reading a repo's file, or read it again.
func (r *PGRepo) SetIgnored(ctx context.Context, repo, by string, ignored bool) error {
	var err error
	if ignored {
		err = r.q.UpsertIgnoredRepo(ctx, sqlcgen.UpsertIgnoredRepoParams{OriginRef: repo, SetBy: by})
	} else {
		err = r.q.DeleteIgnoredRepo(ctx, repo)
	}
	if err != nil {
		return fmt.Errorf("SetIgnored: %w", err)
	}
	return nil
}

// ListIgnored returns the repos the sync does not read.
func (r *PGRepo) ListIgnored(ctx context.Context) ([]string, error) {
	repos, err := r.q.ListIgnoredRepos(ctx)
	if err != nil {
		return nil, fmt.Errorf("ListIgnored: %w", err)
	}
	return repos, nil
}

// InsertSynced stores a claim read from a repo's file, outside the caps that bound
// what people and agents declare.
func (r *PGRepo) InsertSynced(ctx context.Context, n Note) (Note, error) {
	row, err := r.q.InsertSyncedClaim(ctx, sqlcgen.InsertSyncedClaimParams{
		SubjectKind: n.SubjectKind, SubjectID: n.SubjectID, Author: n.Author, Status: n.Status, ExpiresAt: n.ExpiresAt,
		Relation: n.Relation, Value: []byte(n.Value), Audience: nonNil(n.Audience), ContentHash: n.ContentHash,
		Origin: n.Origin, OriginRef: n.OriginRef, OriginRefID: n.OriginRefID, OriginName: n.OriginName, Anchor: n.Anchor,
	})
	if err != nil {
		return Note{}, fmt.Errorf("InsertSynced: %w", err)
	}
	return toNote(row), nil
}

// RenewSynced re-anchors a claim the file still declares.
func (r *PGRepo) RenewSynced(ctx context.Context, id, anchor string, expiresAt time.Time, followAudience bool, audience []string, contentHash string) error {
	err := r.q.RenewSyncedClaim(ctx, sqlcgen.RenewSyncedClaimParams{
		ID: id, Anchor: anchor, ExpiresAt: expiresAt, FollowAudience: followAudience, Audience: nonNil(audience), ContentHash: contentHash,
	})
	if err != nil {
		return fmt.Errorf("RenewSynced: %w", err)
	}
	return nil
}

// DeleteSynced removes the claims with these ids that were read from a file.
func (r *PGRepo) DeleteSynced(ctx context.Context, ids []string) (int64, error) {
	n, err := r.q.DeleteSyncedClaims(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("DeleteSynced: %w", err)
	}
	return n, nil
}

// MarkSyncedUnread stamps every claim of a repo's file as not readable since now.
func (r *PGRepo) MarkSyncedUnread(ctx context.Context, repo string, now time.Time) (int64, error) {
	n, err := r.q.MarkSyncedUnread(ctx, sqlcgen.MarkSyncedUnreadParams{OriginRef: repo, Now: now})
	if err != nil {
		return 0, fmt.Errorf("MarkSyncedUnread: %w", err)
	}
	return n, nil
}
