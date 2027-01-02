package connector

import (
	"context"
	"fmt"
)

// AccountsByConnector maps each enabled AWS connector's id to the account it
// reads. Keyed by connector, so two connectors reading one account both
// appear; a connector whose config names no account has an empty value.
func (s *Service) AccountsByConnector(ctx context.Context) (map[string]string, error) {
	conns, err := s.List(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("AccountsByConnector: %w", err)
	}
	out := map[string]string{}
	for _, c := range conns {
		if c.Type != TypeAWS {
			continue
		}
		full, err := s.getStored(ctx, c.ID)
		if err != nil {
			return nil, fmt.Errorf("AccountsByConnector: get %q: %w", c.ID, err)
		}
		out[c.ID] = awsAccountID(full.Config)
	}
	return out, nil
}

// AssertionAccountsByConnector includes project and subscription connectors,
// whose account identifiers are stored in their encrypted configs. It leaves
// other connector types unmapped; their coverage cannot be inferred here.
func (s *Service) AssertionAccountsByConnector(ctx context.Context) (map[string]string, error) {
	conns, err := s.List(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("AssertionAccountsByConnector: %w", err)
	}
	out := map[string]string{}
	for _, c := range conns {
		if c.Type != TypeAWS && c.Type != TypeGCP && c.Type != TypeAzure {
			continue
		}
		full, err := s.getStored(ctx, c.ID)
		if err != nil {
			return nil, fmt.Errorf("AssertionAccountsByConnector: get %q: %w", c.ID, err)
		}
		switch c.Type {
		case TypeAWS:
			out[c.ID] = awsAccountID(full.Config)
		case TypeGCP:
			out[c.ID] = full.Config["project_id"]
		case TypeAzure:
			out[c.ID] = full.Config["subscription_id"]
		}
	}
	return out, nil
}
