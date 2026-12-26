package connector

import (
	"context"
	"fmt"
)

func (s *Service) GetAssetHashes(ctx context.Context, connectorID string) (map[string]StoredAssetHash, error) {
	hashes, err := s.repo.GetAssetHashes(ctx, connectorID)
	if err != nil {
		return nil, fmt.Errorf("GetAssetHashes: %w", err)
	}
	return hashes, nil
}

func (s *Service) UpsertAssetHashEntries(ctx context.Context, connectorID string, entries []AssetHashEntry) error {
	if err := s.repo.UpsertAssetHashEntries(ctx, connectorID, entries); err != nil {
		return fmt.Errorf("UpsertAssetHashEntries: %w", err)
	}
	return nil
}

// SetAssetHashAccounts records the account of stored hashes written before it
// was (account_id ""), so an account-scoped completeness claim can cover them.
func (s *Service) SetAssetHashAccounts(ctx context.Context, connectorID string, accounts map[string]string) error {
	if err := s.repo.SetAssetHashAccounts(ctx, connectorID, accounts); err != nil {
		return fmt.Errorf("SetAssetHashAccounts: %w", err)
	}
	return nil
}

func (s *Service) DeleteAssetHashes(ctx context.Context, connectorID string, ids []string) error {
	if err := s.repo.DeleteAssetHashes(ctx, connectorID, ids); err != nil {
		return fmt.Errorf("DeleteAssetHashes: %w", err)
	}
	return nil
}
