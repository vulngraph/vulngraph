package jobs

import (
	"context"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/pkg/log"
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

// assetHashWriter is the hash write recordLandedAssets makes.
// *connector.Service implements it.
type assetHashWriter interface {
	UpsertAssetHashEntries(ctx context.Context, connectorID string, entries []connector.AssetHashEntry) error
}

// landedHashWriteTimeout bounds recordLandedAssets' write, which runs after
// the sync failed and often after its context ended.
const landedHashWriteTimeout = 10 * time.Second

// newAssets is the collected assets the stored hashes do not hold yet, nil
// when the stored set was not read (every asset would then look new).
func newAssets(collected []asset.Asset, stored map[string]connector.StoredAssetHash) []asset.Asset {
	if stored == nil {
		return nil
	}
	var out []asset.Asset
	for _, a := range collected {
		if _, ok := stored[a.ID]; !ok {
			out = append(out, a)
		}
	}
	return out
}

// recordLandedAssets records hash rows for the assets new to a sync whose
// inventory write reached ClickHouse but which then failed (a deploy's
// shutdown during the checks, a failed finding write). Hash rows are written
// only when a sync succeeds, so such an asset sat in ClickHouse with no hash:
// never a deletion candidate, it outlived its resource until the table's TTL.
// The rows carry no content hash, so the next sweep still reads the asset as
// changed and runs its checks; they carry its type, region and account, so a
// later complete listing that no longer returns it retires it.
func recordLandedAssets(ctx context.Context, store assetHashWriter, connectorID string, landed []asset.Asset) {
	if len(landed) == 0 {
		return
	}
	entries := make([]connector.AssetHashEntry, 0, len(landed))
	for _, a := range landed {
		e := hashEntry(a)
		e.Hash = ""
		entries = append(entries, e)
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), landedHashWriteTimeout)
	defer cancel()
	if err := store.UpsertAssetHashEntries(wctx, connectorID, entries); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", connectorID).Int("assets", len(entries)).
			Msg("sync: assets a failed sync wrote are not recorded; a later deletion cannot retire them")
	}
}
