package mcpauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ExchangeCode redeems an authorization code (RFC 6749 section 4.1.3 with
// PKCE). The code is spent whether or not the rest checks out; a code
// presented a second time revokes its grant and every token issued under it.
func (s *Service) ExchangeCode(ctx context.Context, clientID, code, redirectURI, verifier, resource string) (Tokens, error) {
	if code == "" || clientID == "" {
		return Tokens{}, oauthErr(ErrCodeInvalidRequest, "code and client_id are required")
	}
	hash := hashSecret(code)
	sp, err := s.repo.SpendSecret(ctx, hash, kindCode, s.now())
	if errors.Is(err, ErrNotFound) {
		return Tokens{}, s.refuseUnspendable(ctx, clientID, hash, kindCode, "the code is unknown, expired or already used")
	}
	if err != nil {
		return Tokens{}, fmt.Errorf("ExchangeCode: %w", err)
	}
	switch {
	case sp.ClientID != clientID:
		return Tokens{}, oauthErr(ErrCodeInvalidGrant, "the code was issued to another client")
	case sp.RedirectURI != redirectURI:
		return Tokens{}, oauthErr(ErrCodeInvalidGrant, "redirect_uri does not match the authorization request")
	case !pkceMatches(sp.CodeChallenge, verifier):
		return Tokens{}, oauthErr(ErrCodeInvalidGrant, "code_verifier does not match the code_challenge")
	case !s.isResource(resource):
		return Tokens{}, oauthErr(ErrCodeInvalidTarget, "resource must be "+s.resource)
	}
	return s.issue(ctx, sp.GrantID, sp.Role)
}

// Refresh rotates a refresh token (OAuth 2.1 section 4.3.1: a public client's
// refresh token is single use). Presenting a rotated one again revokes the
// grant: either the client or a thief has a copy, and the server cannot tell
// which.
func (s *Service) Refresh(ctx context.Context, clientID, refreshToken, resource string) (Tokens, error) {
	if refreshToken == "" || clientID == "" {
		return Tokens{}, oauthErr(ErrCodeInvalidRequest, "refresh_token and client_id are required")
	}
	if !s.isResource(resource) {
		return Tokens{}, oauthErr(ErrCodeInvalidTarget, "resource must be "+s.resource)
	}
	hash := hashSecret(refreshToken)
	sp, err := s.repo.SpendSecret(ctx, hash, kindRefresh, s.now())
	if errors.Is(err, ErrNotFound) {
		return Tokens{}, s.refuseUnspendable(ctx, clientID, hash, kindRefresh, "the refresh token is unknown, expired, revoked or already used")
	}
	if err != nil {
		return Tokens{}, fmt.Errorf("Refresh: %w", err)
	}
	if sp.ClientID != clientID {
		return Tokens{}, oauthErr(ErrCodeInvalidGrant, "the refresh token was issued to another client")
	}
	return s.issue(ctx, sp.GrantID, sp.Role)
}

// refuseUnspendable answers a code or refresh token that could not be spent,
// first revoking the grant of one that was already spent, whichever client
// presents it. When the presenting client is no longer registered the answer
// is invalid_client, so an MCP client registers again instead of sending the
// person to a consent page that cannot know it; otherwise invalid_grant.
func (s *Service) refuseUnspendable(ctx context.Context, clientID, hash, kind, desc string) error {
	s.revokeReplayed(ctx, hash, kind)
	_, err := s.repo.GetClient(ctx, clientID)
	if errors.Is(err, ErrNotFound) {
		return oauthErr(ErrCodeInvalidClient, "the client is not registered; register again")
	}
	if err != nil {
		return fmt.Errorf("refuseUnspendable: %w", err)
	}
	return oauthErr(ErrCodeInvalidGrant, desc)
}

// revokeReplayed revokes the grant of a code or refresh token that was
// already spent. A secret that is merely unknown or expired revokes nothing.
func (s *Service) revokeReplayed(ctx context.Context, hash, kind string) {
	grantID, err := s.repo.SpentGrant(ctx, hash, kind)
	if errors.Is(err, ErrNotFound) {
		return
	}
	if err != nil {
		log.FromContext(ctx).Error().Err(err).Str("kind", kind).Msg("SECURITY: could not tell whether a refused OAuth secret was a replay; its grant, if any, is not revoked")
		return
	}
	if _, err := s.repo.Revoke(ctx, grantID, "", true, s.now()); err != nil && !errors.Is(err, ErrNotFound) {
		log.FromContext(ctx).Error().Err(err).Str("grant_id", grantID).Msg("mcpauth: a replayed secret's grant could not be revoked")
		return
	}
	log.FromContext(ctx).Warn().Str("grant_id", grantID).Str("kind", kind).Msg("SECURITY: a spent OAuth secret was presented again; its grant is revoked")
	s.record(ctx, AuditReplay, AuditTarget, grantID, map[string]any{"kind": kind})
}

func (s *Service) issue(ctx context.Context, grantID string, role Role) (Tokens, error) {
	access, err := randomToken(AccessTokenPrefix, 32)
	if err != nil {
		return Tokens{}, fmt.Errorf("issue: %w", err)
	}
	refresh, err := randomToken(RefreshTokenPrefix, 32)
	if err != nil {
		return Tokens{}, fmt.Errorf("issue: %w", err)
	}
	now := s.now()
	if err := s.repo.InsertTokens(ctx, grantID, hashSecret(access), now.Add(AccessTokenTTL), hashSecret(refresh), now.Add(RefreshTokenTTL)); err != nil {
		return Tokens{}, fmt.Errorf("issue: %w", err)
	}
	return Tokens{AccessToken: access, RefreshToken: refresh, ExpiresIn: int(AccessTokenTTL.Seconds()), Scope: scopeOf(role)}, nil
}

// pkceMatches checks an RFC 7636 S256 verifier against its challenge.
func pkceMatches(challenge, verifier string) bool {
	// RFC 7636 section 4.1: 43 to 128 unreserved characters.
	unreserved := func(r rune) bool { return isBase64URL(r) || r == '.' || r == '~' }
	if len(verifier) < 43 || len(verifier) > 128 || strings.ContainsFunc(verifier, func(r rune) bool { return !unreserved(r) }) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

// Verify authenticates an access token.
func (s *Service) Verify(ctx context.Context, token string) (VerifiedToken, error) {
	if !strings.HasPrefix(token, AccessTokenPrefix) {
		return VerifiedToken{}, ErrNotFound
	}
	v, err := s.repo.VerifyAccessToken(ctx, hashSecret(token), s.now())
	if err != nil {
		return VerifiedToken{}, fmt.Errorf("Verify: %w", err)
	}
	return v, nil
}

// ListGrants returns the signed-in person's live grants; an admin's call
// with all set returns everyone's.
func (s *Service) ListGrants(ctx context.Context, all bool) ([]Grant, error) {
	u, err := person(ctx)
	if err != nil {
		return nil, err
	}
	if all && u.Role != auth.RoleAdmin {
		return nil, fmt.Errorf("%w: only an admin lists everyone's MCP clients", ErrForbidden)
	}
	gs, err := s.repo.ListGrants(ctx, u.ID, all, s.now())
	if err != nil {
		return nil, fmt.Errorf("ListGrants: %w", err)
	}
	return gs, nil
}

// Revoke ends a grant and every token issued under it: the person's own, or
// anyone's for an admin.
func (s *Service) Revoke(ctx context.Context, id string) (Grant, error) {
	u, err := person(ctx)
	if err != nil {
		return Grant{}, err
	}
	if !validID(id) {
		return Grant{}, ErrNotFound
	}
	g, err := s.repo.Revoke(ctx, id, u.ID, u.Role == auth.RoleAdmin, s.now())
	if err != nil {
		return Grant{}, fmt.Errorf("Revoke: %w", err)
	}
	s.record(ctx, AuditRevoke, AuditTarget, g.ID, map[string]any{auditDetailsUser: u.ID, "owner_user_id": g.UserID, "client_id": g.ClientID})
	return g, nil
}

// Sweep deletes expired consents, codes and tokens, grants that can no
// longer authenticate, and clients left without a grant (PGRepo.Sweep).
func (s *Service) Sweep(ctx context.Context) error {
	if err := s.repo.Sweep(ctx, s.now()); err != nil {
		return fmt.Errorf("Sweep: %w", err)
	}
	return nil
}
