package jobs

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// hashEntries is the hash rows a sweep writes: every changed asset, plus every
// unchanged one whose stored row names another account (a row written before
// the account was recorded reads ""). An account-scoped completeness claim
// covers only rows of its own account (isCoveredIn), so a row must carry the
// account it was collected from before its absence can retire it.
func hashEntries(changed, collected []asset.Asset, stored map[string]connector.StoredAssetHash) []connector.AssetHashEntry {
	entries := make([]connector.AssetHashEntry, 0, len(changed))
	written := make(map[string]bool, len(changed))
	add := func(a asset.Asset) {
		written[a.ID] = true
		entries = append(entries, hashEntry(a))
	}
	for _, a := range changed {
		add(a)
	}
	for _, a := range collected {
		if h, ok := stored[a.ID]; ok && !written[a.ID] && h.AccountID != a.AccountID {
			add(a)
		}
	}
	return entries
}

// hashEntry is the stored hash row of an observed asset, its account included:
// a row written without one matches no account-scoped completeness claim, so
// its absence could never retire it.
func hashEntry(a asset.Asset) connector.AssetHashEntry {
	return connector.AssetHashEntry{
		AssetID:     a.ID,
		Hash:        asset.ContentHash(a),
		PubIP:       a.PublicIP,
		PubIPUnread: asset.PublicIPUnread(a),
		AssetName:   a.Name,
		AssetType:   a.Type,
		Region:      a.Region,
		AccountID:   a.AccountID,
	}
}

// securityGroupHashEntry is the hash row a security-group rule event writes:
// the rule read carries no public IP, so the stored one is kept.
func securityGroupHashEntry(a asset.Asset) connector.AssetHashEntry {
	e := hashEntry(a)
	e.PubIP, e.PubIPUnread = "", true
	return e
}
