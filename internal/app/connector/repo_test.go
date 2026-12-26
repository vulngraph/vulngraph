package connector

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIDPlaceholderNames(t *testing.T) {
	for id, want := range map[string][]string{
		"aws:111111111111":                 {"aws:111111111111", "111111111111"},
		"i-0abc":                           {"i-0abc"},
		"arn:aws:iam::111111111111:role/x": {"arn:aws:iam::111111111111:role/x", "x"},
		"trailing/":                        {"trailing/"},
	} {
		require.Equal(t, want, idPlaceholderNames(id), id)
	}
}

// The upsert rotates a placeholder name to the new one, not into prev_name,
// so an ID resolving to an alias reads as no name change in drift
// (TestPGRepo_PlaceholderNameResolvingIsNoRename runs it against Postgres).
func TestUpsertAssetHashEntry_PlaceholderNameIsNoRename(t *testing.T) {
	require.Contains(t, upsertAssetHashEntry,
		"connector_asset_hashes.hash NOT IN ('', $3) AND connector_asset_hashes.curr_name = ANY($10::text[]) THEN $5")
}

// A stored empty hash is a row a failed sync recorded, not a version: every
// change-tracking column treats the first real hash over it as a first write,
// so drift still lists the asset as new (TestPGRepo_EmptyHashRowIsAFirstWrite
// runs it against Postgres).
func TestUpsertAssetHashEntry_EmptyHashIsAFirstWrite(t *testing.T) {
	require.NotContains(t, upsertAssetHashEntry, "connector_asset_hashes.hash != $3")
	require.Equal(t, 5, strings.Count(upsertAssetHashEntry, "connector_asset_hashes.hash NOT IN ('', $3)"),
		"last_changed_at, prev_public_ip, both prev_name branches and change_count")
}

// An interruption keeps the last finished sync's note after its own text, on
// the first interruption and through repeated ones, with the marker the fake
// repository and LastFinishedNote match (TestPGRepo_InterruptedSync_AcrossRealPostgres runs it
// against Postgres).
func TestSetConnectorSyncResult_InterruptionKeepsTheNote(t *testing.T) {
	src, err := os.ReadFile("../../db/queries/connector.sql")
	require.NoError(t, err)
	q := string(src)
	require.Contains(t, q, "COALESCE(substring(sync_error from '"+LastFinishedNote+".*$'), '')")
	require.Contains(t, q, "WHEN sync_error <> '' THEN sqlc.arg('sync_error')::text || '"+LastFinishedNote+"' || sync_error")
}
