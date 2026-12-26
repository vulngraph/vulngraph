package jobs

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

type fakeHashWriter struct {
	ctxErr  error
	entries []connector.AssetHashEntry
	calls   int
	// delay is how long one write takes, cut short by its context.
	delay time.Duration
}

func (f *fakeHashWriter) UpsertAssetHashEntries(ctx context.Context, _ string, entries []connector.AssetHashEntry) error {
	f.ctxErr = ctx.Err()
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			f.calls++
			return ctx.Err()
		}
	}
	f.entries = append(f.entries, entries...)
	f.calls++
	return nil
}

// A failed first sync records every asset with no content hash. The next good
// sync reads them as new, not as stored versions: all are checked, the change
// log diffs none of them against a pre-write version (no history-gap rows),
// and a new package still gets the prompt advisory match.
func TestPlaceholderRowsReadAsNew(t *testing.T) {
	collected := []asset.Asset{
		{ID: "vm-1", Type: "ec2_instance", Region: "us-east-2"},
		{ID: "pkg:npm/left-pad@1.3.0", Type: "package"},
	}
	w := &fakeHashWriter{}
	recordLandedAssets(context.Background(), w, "c-1", newAssets(collected, map[string]connector.StoredAssetHash{}))
	stored := map[string]connector.StoredAssetHash{}
	for _, e := range w.entries {
		stored[e.AssetID] = connector.StoredAssetHash{Hash: e.Hash, AssetType: e.AssetType, Region: e.Region}
	}

	changed, changedIDs, changedExisting := diffAssets(collected, stored)
	require.Len(t, changed, 2, "every asset of the failed sync is still checked")
	require.True(t, changedIDs["vm-1"])
	require.Empty(t, changedExisting, "no stored version to diff against")
	require.True(t, newPackages(collected, changedIDs, stored), "a package of a failed sync is still new to the advisory match")

	stored["vm-1"] = connector.StoredAssetHash{Hash: asset.ContentHash(collected[0]) + "-old", AssetType: "ec2_instance"}
	_, _, changedExisting = diffAssets(collected, stored)
	require.Equal(t, []string{"vm-1"}, changedExisting, "a finished sweep's version is still diffed")
}

// SyncWorker.Work must hand a failed sync's landed assets to
// recordLandedAssets, under an `if runErr != nil`. The behaviour is pinned by
// TestSyncWork_FailedAfterIngestRecordsItsNewAssets, which needs Docker; this
// keeps the call from being dropped in a Docker-free run.
func TestSyncWorkRecordsLandedAssetsOnFailure(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "sync.go", nil, 0)
	require.NoError(t, err)
	found := false
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Work" || fn.Recv == nil || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			ifs, ok := n.(*ast.IfStmt)
			if !ok {
				return true
			}
			cond, ok := ifs.Cond.(*ast.BinaryExpr)
			if !ok || cond.Op != token.NEQ {
				return true
			}
			if x, ok := cond.X.(*ast.Ident); !ok || x.Name != "runErr" {
				return true
			}
			for _, st := range ifs.Body.List {
				if es, ok := st.(*ast.ExprStmt); ok {
					if call, ok := es.X.(*ast.CallExpr); ok {
						if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "recordLandedAssets" && len(call.Args) == 4 {
							if arg, ok := call.Args[3].(*ast.Ident); ok && arg.Name == "landed" {
								found = true
							}
						}
					}
				}
			}
			return true
		})
	}
	require.True(t, found, "SyncWorker.Work no longer records a failed sync's landed assets (recordLandedAssets(..., landed) under if runErr != nil)")
}

// After a shutdown, recording a failed sync's assets writes the first chunk
// and starts no other: every further chunk would run past the 60 seconds a
// stopping worker has.
func TestRecordLandedAssets_ShutdownStopsAfterTheFirstChunk(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := &fakeHashWriter{}
	recordLandedAssets(ctx, w, "c-1", manyAssets(3*landedHashChunk))
	require.Equal(t, 1, w.calls)
	require.Len(t, w.entries, landedHashChunk)
}

// The chunks share one deadline, so a slow store cannot hold the worker one
// bound per chunk.
func TestRecordLandedAssets_StopsAtItsBudget(t *testing.T) {
	entries := make([]connector.AssetHashEntry, 10*landedHashChunk)
	w := &fakeHashWriter{delay: 40 * time.Millisecond}
	began := time.Now()
	recordLandedWithin(context.Background(), w, "c-1", entries, 100*time.Millisecond)
	require.Less(t, time.Since(began), time.Second, "the write ran past its budget")
	require.LessOrEqual(t, w.calls, 3)
}

func manyAssets(n int) []asset.Asset {
	out := make([]asset.Asset, n)
	for i := range out {
		out[i] = asset.Asset{ID: fmt.Sprintf("vol-%d", i), Type: "ebs_volume"}
	}
	return out
}

// A failed first sync of a large estate records its rows in bounded chunks.
func TestRecordLandedAssets_Chunks(t *testing.T) {
	landed := make([]asset.Asset, 2*landedHashChunk+1)
	for i := range landed {
		landed[i] = asset.Asset{ID: string(rune('a'+i%26)) + "-" + time.Duration(i).String(), Type: "ebs_volume"}
	}
	w := &fakeHashWriter{}
	recordLandedAssets(context.Background(), w, "c-1", landed)
	require.Equal(t, 3, w.calls)
	require.Len(t, w.entries, len(landed))
}

// A sync whose inventory write landed and which then failed (live: a deploy's
// shutdown during the checks left launch templates and volumes in ClickHouse
// with no hash row) records the new assets anyway, so their absence from a
// later complete listing retires them instead of leaving ghosts until the TTL.
func TestRecordLandedAssets_NewAssetsOfAFailedSyncCanBeRetired(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{"lt-old": {Hash: "h", AssetType: "launch_template", Region: "us-east-2", AccountID: "123456789012"}}
	collected := []asset.Asset{
		{ID: "lt-old", Type: "launch_template", Region: "us-east-2", AccountID: "123456789012"},
		{ID: "lt-new", Type: "launch_template", Region: "us-east-2", AccountID: "123456789012", Name: "karpenter"},
	}
	landed := newAssets(collected, stored)
	require.Len(t, landed, 1)
	require.Equal(t, "lt-new", landed[0].ID)
	require.Nil(t, newAssets(collected, nil), "an unread stored set makes every asset look new")

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the sync failed because the worker is shutting down
	w := &fakeHashWriter{}
	recordLandedAssets(ctx, w, "c-1", landed)
	require.NoError(t, w.ctxErr, "the hash write ran on the cancelled context")
	require.Len(t, w.entries, 1)
	e := w.entries[0]
	require.Equal(t, "launch_template", e.AssetType)
	require.Equal(t, "us-east-2", e.Region)
	require.Equal(t, "123456789012", e.AccountID)
	require.NotEqual(t, asset.ContentHash(landed[0]), e.Hash, "the next sweep must still run the asset's checks")

	// A later complete listing that no longer returns it makes it a candidate.
	stored["lt-new"] = connector.StoredAssetHash{Hash: e.Hash, AssetType: e.AssetType, Region: e.Region, AccountID: e.AccountID}
	covered := map[coverageKey]bool{{account: "123456789012", region: "us-east-2", typ: "launch_template"}: true}
	decision := findDeletedAssets(stored, collected[:1], covered)
	require.Equal(t, []string{"lt-new"}, decision.Deleted)
}
