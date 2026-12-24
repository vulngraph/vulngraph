package connector

import (
	"context"
	"fmt"
)

// AccountName is the name an AWS connector's own account goes by: for an org
// child, the name AWS Organizations lists for its account; for any other AWS
// connector, the connector's own name, which a person chose for the account
// it reads. "" when there is no name to give (another connector type, an org
// child whose account the discovery has not named): the account is then
// named by its id. An org child is never named by its connector name, which
// discovery derives from the account id. A failed read is an error.
func (s *Service) AccountName(ctx context.Context, c Connector) (string, error) {
	if c.Type != TypeAWS {
		return "", nil
	}
	orgID := c.Config[ChildKeyOrgConnectorID]
	if orgID == "" {
		return c.Name, nil
	}
	// One row by its key: every child sync asks, and the org's whole account
	// list is far larger than the one name it needs.
	name, err := s.repo.OrgAccountName(ctx, orgID, c.Config["aws_account_id"])
	if err != nil {
		return "", fmt.Errorf("AccountName: %w", err)
	}
	return name, nil
}
