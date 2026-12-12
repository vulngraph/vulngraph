package mcpauth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// secret kinds in oauth_secrets.
const (
	kindCode    = "code"
	kindAccess  = "access"
	kindRefresh = "refresh"
)

// spent is a code or refresh token SpendSecret marked used.
type spent struct {
	GrantID       string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Resource      string
	Role          Role
}

// PGRepo implements Repo on Postgres.
type PGRepo struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool, q: sqlcgen.New(pool)} }

// InsertClient stores a client while fewer than maxClients are registered;
// ErrTooManyClients past the cap. The count and the insert run under one
// advisory lock, so concurrent registrations cannot all see room.
func (r *PGRepo) InsertClient(ctx context.Context, c Client, maxClients int) (Client, error) {
	var row sqlcgen.OauthClient
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		q := r.q.WithTx(tx)
		if err := q.LockOAuthClients(ctx); err != nil {
			return err
		}
		var err error
		row, err = q.InsertOAuthClient(ctx, sqlcgen.InsertOAuthClientParams{ID: c.ID, Name: c.Name, RedirectUris: c.RedirectURIs, MaxClients: int64(maxClients)})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Client{}, ErrTooManyClients
	}
	if err != nil {
		return Client{}, fmt.Errorf("InsertClient: %w", err)
	}
	return Client{ID: row.ID, Name: row.Name, RedirectURIs: row.RedirectUris, CreatedAt: row.CreatedAt}, nil
}

func (r *PGRepo) GetClient(ctx context.Context, id string) (Client, error) {
	row, err := r.q.GetOAuthClient(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, fmt.Errorf("GetClient: %w", err)
	}
	return Client{ID: row.ID, Name: row.Name, RedirectURIs: row.RedirectUris, CreatedAt: row.CreatedAt}, nil
}

// ListClients returns every registered client, newest first.
func (r *PGRepo) ListClients(ctx context.Context, now time.Time) ([]RegisteredClient, error) {
	rows, err := r.q.ListOAuthClients(ctx, sqlcgen.ListOAuthClientsParams{GrantNotBefore: now.Add(-MaxGrantAge), Now: now})
	if err != nil {
		return nil, fmt.Errorf("ListClients: %w", err)
	}
	out := make([]RegisteredClient, len(rows))
	for i, row := range rows {
		out[i] = RegisteredClient{
			Client:     Client{ID: row.ID, Name: row.Name, RedirectURIs: row.RedirectUris, CreatedAt: row.CreatedAt},
			LiveGrants: int(row.LiveGrants), PendingRequests: int(row.PendingRequests),
		}
	}
	return out, nil
}

// DeleteClient removes a client with its consents, grants, codes and tokens.
func (r *PGRepo) DeleteClient(ctx context.Context, id string) (Client, error) {
	row, err := r.q.DeleteOAuthClient(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, fmt.Errorf("DeleteClient: %w", err)
	}
	return Client{ID: row.ID, Name: row.Name, RedirectURIs: row.RedirectUris, CreatedAt: row.CreatedAt}, nil
}

// InsertAuthRequest holds a consent while its client has fewer than
// maxPending unexpired ones; ErrTooManyRequests past the cap. The count and
// the insert run under the client's advisory lock.
func (r *PGRepo) InsertAuthRequest(ctx context.Context, a AuthRequest, maxPending int, now time.Time) (AuthRequest, error) {
	var row sqlcgen.OauthAuthRequest
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		q := r.q.WithTx(tx)
		if err := q.LockOAuthClientRequests(ctx, a.ClientID); err != nil {
			return err
		}
		var err error
		row, err = q.InsertOAuthAuthRequest(ctx, sqlcgen.InsertOAuthAuthRequestParams{
			ClientID: a.ClientID, RedirectUri: a.RedirectURI, State: a.State, CodeChallenge: a.CodeChallenge,
			Scope: string(a.Role), Resource: a.Resource, ExpiresAt: a.ExpiresAt, Now: now, MaxPending: int64(maxPending),
		})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AuthRequest{}, ErrTooManyRequests
	}
	if err != nil {
		return AuthRequest{}, fmt.Errorf("InsertAuthRequest: %w", err)
	}
	a.ID = row.ID
	return a, nil
}

func (r *PGRepo) GetAuthRequest(ctx context.Context, id string, now time.Time) (AuthRequest, error) {
	row, err := r.q.GetOAuthAuthRequest(ctx, sqlcgen.GetOAuthAuthRequestParams{ID: id, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return AuthRequest{}, ErrNotFound
	}
	if err != nil {
		return AuthRequest{}, fmt.Errorf("GetAuthRequest: %w", err)
	}
	return AuthRequest{
		ID: row.ID, ClientID: row.ClientID, ClientName: row.ClientName, RedirectURI: row.RedirectUri, State: row.State,
		CodeChallenge: row.CodeChallenge, Role: Role(row.Scope), Resource: row.Resource, ExpiresAt: row.ExpiresAt,
	}, nil
}

func (r *PGRepo) TakeAuthRequest(ctx context.Context, id string, now time.Time) (AuthRequest, error) {
	row, err := r.q.TakeOAuthAuthRequest(ctx, sqlcgen.TakeOAuthAuthRequestParams{ID: id, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return AuthRequest{}, ErrNotFound
	}
	if err != nil {
		return AuthRequest{}, fmt.Errorf("TakeAuthRequest: %w", err)
	}
	return AuthRequest{
		ID: row.ID, ClientID: row.ClientID, RedirectURI: row.RedirectUri, State: row.State,
		CodeChallenge: row.CodeChallenge, Role: Role(row.Scope), Resource: row.Resource, ExpiresAt: row.ExpiresAt,
	}, nil
}

// InsertGrantWithCode stores a grant and its authorization code in one
// transaction, stamping the client as granted first: ErrNotFound when the
// client was deleted meanwhile.
func (r *PGRepo) InsertGrantWithCode(ctx context.Context, g Grant, codeHash, redirectURI, challenge string, codeExpires time.Time) (Grant, error) {
	var out Grant
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		q := r.q.WithTx(tx)
		if _, err := q.MarkOAuthClientGranted(ctx, g.ClientID); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		row, err := q.InsertOAuthGrant(ctx, sqlcgen.InsertOAuthGrantParams{
			ClientID: g.ClientID, UserID: g.UserID, Scope: string(g.Role),
			AllowedTools: g.Limits.Tools, AllowedAccounts: g.Limits.Accounts, Resource: g.Resource,
		})
		if err != nil {
			return err
		}
		out = toGrant(row)
		return q.InsertOAuthSecret(ctx, sqlcgen.InsertOAuthSecretParams{
			SecretHash: codeHash, GrantID: row.ID, Kind: kindCode, RedirectUri: redirectURI, CodeChallenge: challenge, ExpiresAt: codeExpires,
		})
	})
	if errors.Is(err, ErrNotFound) {
		return Grant{}, ErrNotFound
	}
	if err != nil {
		return Grant{}, fmt.Errorf("InsertGrantWithCode: %w", err)
	}
	return out, nil
}

// InsertTokens stores an access and a refresh token for a grant.
func (r *PGRepo) InsertTokens(ctx context.Context, grantID, accessHash string, accessExpires time.Time, refreshHash string, refreshExpires time.Time) error {
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		q := r.q.WithTx(tx)
		if err := q.InsertOAuthSecret(ctx, sqlcgen.InsertOAuthSecretParams{
			SecretHash: accessHash, GrantID: grantID, Kind: kindAccess, ExpiresAt: accessExpires,
		}); err != nil {
			return err
		}
		return q.InsertOAuthSecret(ctx, sqlcgen.InsertOAuthSecretParams{
			SecretHash: refreshHash, GrantID: grantID, Kind: kindRefresh, ExpiresAt: refreshExpires,
		})
	})
	if err != nil {
		return fmt.Errorf("InsertTokens: %w", err)
	}
	return nil
}

// SpendSecret marks a live code or refresh token used. ErrNotFound when it
// is unknown, expired or spent, its grant revoked or older than MaxGrantAge,
// or its owner disabled.
func (r *PGRepo) SpendSecret(ctx context.Context, hash, kind string, now time.Time) (spent, error) {
	row, err := r.q.SpendOAuthSecret(ctx, sqlcgen.SpendOAuthSecretParams{SecretHash: hash, Kind: kind, Now: now, GrantNotBefore: now.Add(-MaxGrantAge)})
	if errors.Is(err, pgx.ErrNoRows) {
		return spent{}, ErrNotFound
	}
	if err != nil {
		return spent{}, fmt.Errorf("SpendSecret: %w", err)
	}
	return spent{GrantID: row.GrantID, ClientID: row.ClientID, RedirectURI: row.RedirectUri,
		CodeChallenge: row.CodeChallenge, Resource: row.Resource, Role: Role(row.Scope)}, nil
}

// SpentGrant returns the grant of a code or refresh token that was already
// used, or ErrNotFound.
func (r *PGRepo) SpentGrant(ctx context.Context, hash, kind string) (string, error) {
	id, err := r.q.SpentOAuthSecretGrant(ctx, sqlcgen.SpentOAuthSecretGrantParams{SecretHash: hash, Kind: kind})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("SpentGrant: %w", err)
	}
	return id, nil
}

func (r *PGRepo) VerifyAccessToken(ctx context.Context, hash string, now time.Time) (VerifiedToken, error) {
	row, err := r.q.VerifyOAuthAccessToken(ctx, sqlcgen.VerifyOAuthAccessTokenParams{SecretHash: hash, Now: now, GrantNotBefore: now.Add(-MaxGrantAge)})
	if errors.Is(err, pgx.ErrNoRows) {
		return VerifiedToken{}, ErrNotFound
	}
	if err != nil {
		return VerifiedToken{}, fmt.Errorf("VerifyAccessToken: %w", err)
	}
	v := VerifiedToken{
		Grant: toGrant(row.OauthGrant), ExpiresAt: row.TokenExpiresAt,
		OwnerEmail: row.OwnerEmail, OwnerRole: row.OwnerRole, OwnerCreatedAt: row.OwnerCreatedAt,
		OwnerAuthorityVersion: row.OwnerAuthorityVersion,
	}
	if row.OwnerAdminSince.Valid {
		v.OwnerAdminSince = row.OwnerAdminSince.Time
	}
	// last_used_at is informational; a failed write does not refuse the token.
	_ = r.q.TouchOAuthGrant(ctx, sqlcgen.TouchOAuthGrantParams{ID: v.Grant.ID, Now: now, StaleBefore: now.Add(-time.Minute)})
	return v, nil
}

// Revoke revokes a live grant and deletes its codes and tokens. anyUser
// lets an admin revoke another person's grant.
func (r *PGRepo) Revoke(ctx context.Context, id, userID string, anyUser bool, now time.Time) (Grant, error) {
	var out Grant
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		q := r.q.WithTx(tx)
		row, err := q.RevokeOAuthGrant(ctx, sqlcgen.RevokeOAuthGrantParams{ID: id, UserID: nullUUID(userID), AnyUser: anyUser, Now: now})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		out = toGrant(row)
		_, err = q.DeleteOAuthSecretsForGrant(ctx, id)
		return err
	})
	if errors.Is(err, ErrNotFound) {
		return Grant{}, ErrNotFound
	}
	if err != nil {
		return Grant{}, fmt.Errorf("Revoke: %w", err)
	}
	return out, nil
}

// ListGrants returns live grants: unrevoked, within MaxGrantAge and holding
// an unspent, unexpired code or token.
func (r *PGRepo) ListGrants(ctx context.Context, userID string, anyUser bool, now time.Time) ([]Grant, error) {
	rows, err := r.q.ListOAuthGrants(ctx, sqlcgen.ListOAuthGrantsParams{
		UserID: nullUUID(userID), AnyUser: anyUser, GrantNotBefore: now.Add(-MaxGrantAge), Now: now,
	})
	if err != nil {
		return nil, fmt.Errorf("ListGrants: %w", err)
	}
	out := make([]Grant, len(rows))
	for i, row := range rows {
		out[i] = toGrant(row.OauthGrant)
		out[i].ClientName, out[i].RedirectURIs = row.ClientName, row.RedirectUris
	}
	return out, nil
}

// Sweep deletes expired consents and secrets, grants that can no longer
// authenticate, and then clients without a grant: one that never got a
// grant UnusedClientTTL after it registered, and one that did once its last
// grant could no longer be alive (MaxGrantAge plus RefreshTokenTTL after it
// was granted), so a client that keeps its client_id can be approved again.
func (r *PGRepo) Sweep(ctx context.Context, now time.Time) error {
	if _, err := r.q.DeleteExpiredOAuthAuthRequests(ctx, now); err != nil {
		return fmt.Errorf("Sweep: %w", err)
	}
	if _, err := r.q.DeleteDeadOAuthGrants(ctx, sqlcgen.DeleteDeadOAuthGrantsParams{
		GrantNotBefore: now.Add(-MaxGrantAge), Now: now, SpentAfter: now.Add(-time.Minute),
	}); err != nil {
		return fmt.Errorf("Sweep: %w", err)
	}
	if _, err := r.q.DeleteExpiredOAuthSecrets(ctx, now); err != nil {
		return fmt.Errorf("Sweep: %w", err)
	}
	if _, err := r.q.DeleteUnusedOAuthClients(ctx, sqlcgen.DeleteUnusedOAuthClientsParams{
		UnusedCutoff: now.Add(-UnusedClientTTL), GrantedCutoff: now.Add(-MaxGrantAge - RefreshTokenTTL),
	}); err != nil {
		return fmt.Errorf("Sweep: %w", err)
	}
	return nil
}

// nullUUID keeps a uuid-typed parameter valid when no user is named (an
// admin's any-user read): the all-zero uuid matches nobody.
func nullUUID(id string) string {
	if id == "" {
		return "00000000-0000-0000-0000-000000000000"
	}
	return id
}

func toGrant(r sqlcgen.OauthGrant) Grant {
	g := Grant{
		ID: r.ID, ClientID: r.ClientID, UserID: r.UserID, Role: Role(r.Scope), Resource: r.Resource, CreatedAt: r.CreatedAt,
		Limits: auth.CredentialLimits{Tools: r.AllowedTools, Accounts: r.AllowedAccounts},
	}
	if r.LastUsedAt.Valid {
		t := r.LastUsedAt.Time
		g.LastUsedAt = &t
	}
	return g
}
