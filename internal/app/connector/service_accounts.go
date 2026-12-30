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
