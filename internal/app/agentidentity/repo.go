package agentidentity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// uniqueViolation is the Postgres SQLSTATE for a unique-constraint violation.
const uniqueViolation = "23505"

// PGRepo implements Repository on Postgres.
type PGRepo struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool, q: sqlcgen.New(pool)} }

func (r *PGRepo) Create(ctx context.Context, id Identity) (Identity, error) {
	row, err := r.q.InsertAgentIdentity(ctx, sqlcgen.InsertAgentIdentityParams{
		Name: id.Name, Issuer: id.Issuer, Audience: id.Audience, Subject: id.Subject,
		Scope: string(id.Scope), MaxTtlSeconds: int32(id.MaxTTLSeconds), OwnerUserID: id.OwnerUserID,
		AllowedTools: id.Limits.Tools, AllowedAccounts: id.Limits.Accounts,
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
		return Identity{}, ErrDuplicate
	}
	if err != nil {
		return Identity{}, fmt.Errorf("Create: %w", err)
	}
	return toIdentity(row), nil
}

func (r *PGRepo) List(ctx context.Context) ([]Identity, error) {
	rows, err := r.q.ListAgentIdentities(ctx)
	if err != nil {
		return nil, fmt.Errorf("List: %w", err)
	}
	return toIdentities(rows), nil
}

// SetEnabled also deletes the identity's tokens when it is turned off, so
// turning it back on does not revive credentials issued before.
func (r *PGRepo) SetEnabled(ctx context.Context, id string, enabled bool) (Identity, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Identity{}, fmt.Errorf("SetEnabled: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful commit

	q := r.q.WithTx(tx)
	row, err := q.SetAgentIdentityEnabled(ctx, sqlcgen.SetAgentIdentityEnabledParams{ID: id, Enabled: enabled})
	if err != nil {
		return Identity{}, notFoundOr(err, "SetEnabled")
	}
	if !enabled {
		if _, err := q.DeleteAgentTokensForIdentity(ctx, id); err != nil {
			return Identity{}, fmt.Errorf("SetEnabled: drop tokens: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Identity{}, fmt.Errorf("SetEnabled: commit: %w", err)
	}
	return toIdentity(row), nil
}

func (r *PGRepo) Delete(ctx context.Context, id string) (Identity, error) {
	row, err := r.q.DeleteAgentIdentity(ctx, id)
	if err != nil {
		return Identity{}, notFoundOr(err, "Delete")
	}
	return toIdentity(row), nil
}

func (r *PGRepo) Candidates(ctx context.Context, issuer string) ([]Identity, error) {
	rows, err := r.q.ListAgentIdentityCandidates(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("Candidates: %w", err)
	}
	return toIdentities(rows), nil
}

func (r *PGRepo) IssueToken(ctx context.Context, identityID string, generation int64, tokenHash string, now, expiresAt time.Time, maxActive int) (string, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("IssueToken: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful commit

	q := r.q.WithTx(tx)
	if _, err := q.LockAgentIdentityForIssue(ctx, sqlcgen.LockAgentIdentityForIssueParams{ID: identityID, Generation: generation}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrIdentityChanged
		}
		return "", fmt.Errorf("IssueToken: lock identity: %w", err)
	}
	if _, err := q.DeleteExpiredAgentTokens(ctx, sqlcgen.DeleteExpiredAgentTokensParams{IdentityID: identityID, ExpiresAt: now}); err != nil {
		return "", fmt.Errorf("IssueToken: purge expired: %w", err)
	}
	id, err := q.InsertAgentTokenIfRoom(ctx, sqlcgen.InsertAgentTokenIfRoomParams{
		IdentityID: identityID, TokenHash: tokenHash, ExpiresAt: expiresAt, Now: now, MaxActive: int64(maxActive),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrTooManyTokens
	}
	if err != nil {
		return "", fmt.Errorf("IssueToken: insert: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("IssueToken: commit: %w", err)
	}
	return id, nil
}

func (r *PGRepo) Verify(ctx context.Context, tokenHash string, now time.Time) (VerifiedToken, error) {
	row, err := r.q.VerifyAgentToken(ctx, sqlcgen.VerifyAgentTokenParams{TokenHash: tokenHash, Now: now})
	if err != nil {
		return VerifiedToken{}, notFoundOr(err, "Verify")
	}
	tok := VerifiedToken{
		TokenID: row.TokenID, ExpiresAt: row.TokenExpiresAt, Identity: toIdentity(row.AgentIdentity),
		OwnerEmail: row.OwnerEmail, OwnerRole: row.OwnerRole, OwnerCreatedAt: row.OwnerCreatedAt,
		OwnerAuthorityVersion: row.OwnerAuthorityVersion,
	}
	if row.OwnerAdminSince.Valid {
		tok.OwnerAdminSince = row.OwnerAdminSince.Time
	}
	return tok, nil
}

func notFoundOr(err error, op string) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return fmt.Errorf("%s: %w", op, err)
}

func toIdentity(r sqlcgen.AgentIdentity) Identity {
	return Identity{
		ID: r.ID, Name: r.Name, Issuer: r.Issuer, Audience: r.Audience, Subject: r.Subject,
		Scope: Scope(r.Scope), MaxTTLSeconds: int(r.MaxTtlSeconds), Enabled: r.Enabled,
		OwnerUserID: r.OwnerUserID, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, RevocationGeneration: r.RevocationGeneration,
		Limits: auth.CredentialLimits{Tools: r.AllowedTools, Accounts: r.AllowedAccounts},
	}
}

func toIdentities(rows []sqlcgen.AgentIdentity) []Identity {
	out := make([]Identity, len(rows))
	for i, r := range rows {
		out[i] = toIdentity(r)
	}
	return out
}
