package jobs

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// hashAccountLookup reads the account of stored assets.
type hashAccountLookup interface {
	AccountsByIDs(ctx context.Context, ids []string) (map[string]string, error)
}

// hashAccountWriter records an account on stored hashes that had none.
type hashAccountWriter interface {
	SetAssetHashAccounts(ctx context.Context, connectorID string, accounts map[string]string) error
}

// maxHashAccountRepairs bounds the account reads one sweep makes; the rest are
// repaired by the sweeps after it.
const maxHashAccountRepairs = confirmedDeletionLimit

// repairHashAccounts gives an absent stored hash with no account (written
// before migration 00055 recorded it) the account its asset row names, in
// hashes and in Postgres. An AWS completeness claim covers only rows of its
// own account (isCoveredIn), and hashEntries records the account only of
// assets a sweep still collects, so an asset deleted before the column
// existed would otherwise never become a deletion candidate.
//
// The account is the one the collector stamped on the asset row, the value
// hashEntries would have written. A row whose asset has no account, or no
// row, stays unknown and is never retired; a failed read repairs nothing.
// Only a sweep with an account-scoped claim reads anything: an account-less
// claim already covers rows of any account.
func repairHashAccounts(ctx context.Context, lookup hashAccountLookup, store hashAccountWriter, connectorID string, res collect.Result, hashes map[string]connector.StoredAssetHash) {
	if len(hashes) == 0 || !hasAccountClaim(res.CompletedEnumerations) {
		return
	}
	seen := make(map[string]bool, len(res.Assets))
	for _, a := range res.Assets {
		seen[a.ID] = true
	}
	var ids []string
	for id, h := range hashes {
		if h.AccountID == "" && h.AssetType != "" && !seen[id] {
			ids = append(ids, id)
			if len(ids) == maxHashAccountRepairs {
				break
			}
		}
	}
	if len(ids) == 0 {
		return
	}
	logger := log.FromContext(ctx).With().Str("connector_id", connectorID).Logger()
	accounts, err := lookup.AccountsByIDs(ctx, ids)
	if err != nil {
		logger.Warn().Err(err).Int("hashes", len(ids)).
			Msg("sync: account read for stored hashes without one failed; they stay uncovered this sweep")
		return
	}
	found := make(map[string]string, len(accounts))
	for id, account := range accounts {
		if h, ok := hashes[id]; ok && account != "" && h.AccountID == "" {
			found[id] = account
			h.AccountID = account
			hashes[id] = h
		}
	}
	if len(found) == 0 {
		return
	}
	if err := store.SetAssetHashAccounts(ctx, connectorID, found); err != nil {
		logger.Warn().Err(err).Int("hashes", len(found)).
			Msg("sync: recording the account of stored hashes failed; the next sweep reads it again")
	}
	logger.Info().Int("hashes", len(found)).Int("unresolved", len(ids)-len(found)).
		Msg("sync: recorded the account of stored hashes written before it was kept")
}

func hasAccountClaim(completed []collect.ScopeEnumeration) bool {
	for _, se := range completed {
		if se.Account != "" {
			return true
		}
	}
	return false
}
