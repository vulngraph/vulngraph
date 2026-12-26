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

// diffAssets splits a sweep's collected assets against the stored hashes:
// the assets to write and check (new or changed), as a list and a set, and
// those of them a finished sweep stored a version of, whose pre-write version
// the change log diffs against.
func diffAssets(collected []asset.Asset, stored map[string]connector.StoredAssetHash) (changed []asset.Asset, changedIDs map[string]bool, changedExisting []string) {
	changedIDs = make(map[string]bool)
	for _, a := range collected {
		h, exists := stored[a.ID]
		if exists && h.Hash == asset.ContentHash(a) {
			continue
		}
		changed = append(changed, a)
		changedIDs[a.ID] = true
		if hasStoredVersion(stored, a.ID) {
			changedExisting = append(changedExisting, a.ID)
		}
	}
	return changed, changedIDs, changedExisting
}

// hasStoredVersion reports whether the stored hashes hold a version of the
// asset an earlier sweep finished. A row with no content hash is one a failed
// sync recorded for an asset it wrote (recordLandedAssets): the asset is still
// new, to the drift feed, the change log and the prompt advisory match alike.
func hasStoredVersion(stored map[string]connector.StoredAssetHash, id string) bool {
	h, ok := stored[id]
	return ok && h.Hash != ""
}

// assetHashWriter is the hash write recordLandedAssets makes.
// *connector.Service implements it.
type assetHashWriter interface {
	UpsertAssetHashEntries(ctx context.Context, connectorID string, entries []connector.AssetHashEntry) error
}

// landedHashWriteBudget is one deadline for the whole of recordLandedAssets'
// write, which runs after the sync failed and often after its context ended:
// short enough that a stopping worker, which has 60 seconds, finishes it.
const landedHashWriteBudget = 15 * time.Second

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
	recordLandedWithin(ctx, store, connectorID, entries, landedHashWriteBudget)
}

// landedHashChunk is how many rows one recordLandedAssets write carries.
const landedHashChunk = 2000

// recordLandedWithin writes entries in chunks (landedHashChunk) under one
// detached deadline of budget. The first chunk is written even when ctx has
// ended, the usual case after a shutdown; once ctx has ended no further chunk
// starts. Rows left unwritten are logged: a later finished sync records the
// ones it still collects, and the ones gone by then stay unretirable.
func recordLandedWithin(ctx context.Context, store assetHashWriter, connectorID string, entries []connector.AssetHashEntry, budget time.Duration) {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
	defer cancel()
	for start := 0; start < len(entries); start += landedHashChunk {
		if start > 0 && ctx.Err() != nil {
			log.FromContext(ctx).Warn().Str("connector_id", connectorID).Int("unrecorded", len(entries)-start).Int("assets", len(entries)).
				Msg("sync: stopped recording a failed sync's assets at shutdown; the unrecorded ones are retirable only once a later sync sees them")
			return
		}
		chunk := entries[start:min(start+landedHashChunk, len(entries))]
		if err := store.UpsertAssetHashEntries(wctx, connectorID, chunk); err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("connector_id", connectorID).Int("unrecorded", len(entries)-start).Int("assets", len(entries)).
				Msg("sync: assets a failed sync wrote are not recorded; a later deletion cannot retire them")
			return
		}
	}
}
