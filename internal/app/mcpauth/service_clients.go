package mcpauth

import (
	"context"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// admin is person, for an admin only: the registry is the deployment's, not
// one person's.
func admin(ctx context.Context) (auth.User, error) {
	u, err := person(ctx)
	if err != nil {
		return auth.User{}, err
	}
	if u.Role != auth.RoleAdmin {
		return auth.User{}, fmt.Errorf("%w: only an admin manages registered MCP clients", ErrForbidden)
	}
	return u, nil
}

// ListClients returns every registered client, for an admin to clear junk
// registrations from a full registry.
func (s *Service) ListClients(ctx context.Context) ([]RegisteredClient, error) {
	if _, err := admin(ctx); err != nil {
		return nil, err
	}
	cs, err := s.repo.ListClients(ctx, s.now())
	if err != nil {
		return nil, fmt.Errorf("ListClients: %w", err)
	}
	return cs, nil
}

// DeleteClient removes a registered client and, with it, every consent,
// grant, code and token it holds.
func (s *Service) DeleteClient(ctx context.Context, id string) error {
	u, err := admin(ctx)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(id, ClientIDPrefix) || len(id) != len(ClientIDPrefix)+32 {
		return ErrNotFound
	}
	c, err := s.repo.DeleteClient(ctx, id)
	if err != nil {
		return fmt.Errorf("DeleteClient: %w", err)
	}
	s.record(ctx, AuditDeleteClnt, AuditTargetClnt, c.ID, map[string]any{auditDetailsUser: u.ID, "client_name": c.Name})
	return nil
}
