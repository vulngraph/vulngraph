package mcpauth

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// TokenAuthenticator lets RequireAuth verify a gpo_ access token. It resolves
// to the APIKeyRecord of a key owned by the person who approved the client,
// with the role and limits they chose, marked as an OAuth grant so it reaches
// only the MCP endpoint.
type TokenAuthenticator struct{ Svc *Service }

func (a TokenAuthenticator) Verify(ctx context.Context, plaintext string) (auth.APIKeyRecord, error) {
	v, err := a.Svc.Verify(ctx, plaintext)
	if err != nil {
		return auth.APIKeyRecord{}, fmt.Errorf("Verify: %w", err)
	}
	return auth.APIKeyRecord{
		ID:                    v.Grant.ID,
		UserID:                v.Grant.UserID,
		Name:                  "oauth:" + v.Grant.ClientID,
		Scope:                 string(v.Grant.Role),
		OwnerEmail:            v.OwnerEmail,
		OwnerRole:             auth.Role(v.OwnerRole),
		OwnerCreatedAt:        v.OwnerCreatedAt,
		OwnerAdminSince:       v.OwnerAdminSince,
		OwnerAuthorityVersion: v.OwnerAuthorityVersion,
		ExpiresAt:             v.ExpiresAt,
		OAuthGrantID:          v.Grant.ID,
		Limits:                v.Grant.Limits,
	}, nil
}
