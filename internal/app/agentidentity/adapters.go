package agentidentity

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// WorkloadVerifier adapts auth.WorkloadVerifier to TokenVerifier.
type WorkloadVerifier struct{ V *auth.WorkloadVerifier }

func (a WorkloadVerifier) Verify(ctx context.Context, issuer, audience, raw string) (Claims, error) {
	c, err := a.V.Verify(ctx, issuer, audience, raw)
	if err != nil {
		return Claims{}, fmt.Errorf("Verify: %w", err)
	}
	return Claims{Issuer: c.Issuer, Subject: c.Subject}, nil
}

// TokenAuthenticator lets RequireAuth verify a gpa_ token: it resolves to the
// APIKeyRecord of an API key owned by the identity's owner, with the
// identity's scope, so every rule that keys on an API key applies to it.
type TokenAuthenticator struct{ Svc *Service }

func (a TokenAuthenticator) Verify(ctx context.Context, plaintext string) (auth.APIKeyRecord, error) {
	tok, err := a.Svc.Verify(ctx, plaintext)
	if err != nil {
		return auth.APIKeyRecord{}, fmt.Errorf("Verify: %w", err)
	}
	return auth.APIKeyRecord{
		ID:                    tok.TokenID,
		UserID:                tok.Identity.OwnerUserID,
		Name:                  tok.Identity.Name,
		Scope:                 string(tok.Identity.Scope),
		OwnerEmail:            tok.OwnerEmail,
		OwnerRole:             auth.Role(tok.OwnerRole),
		OwnerCreatedAt:        tok.OwnerCreatedAt,
		OwnerAdminSince:       tok.OwnerAdminSince,
		OwnerAuthorityVersion: tok.OwnerAuthorityVersion,
		ExpiresAt:             tok.ExpiresAt,
		AgentIdentityID:       tok.Identity.ID,
		Limits:                tok.Identity.Limits,
	}, nil
}
