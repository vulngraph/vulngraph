package graphstore

import (
	"context"

	ladybug "github.com/vulngraph/vulngraph/internal/graphdb/ladybug"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// bulkSyncCopy is loadGraph through a Ladybug loader on a borrowed write
// connection, the shape the Ladybug-backed tests load their fixtures with.
func bulkSyncCopy(ctx context.Context, conn *ladybug.Connection, assets []asset.Asset, edges []asset.Edge, ov reachOverlay, sigByResource map[string]NodeSignals, reachComplete bool, threads int, verifyExpired expiredEphemeralVerifier, boosted map[string]uint8) (copyStats, error) {
	ld, err := newLadybugLoader(conn, threads)
	if err != nil {
		return copyStats{}, err
	}
	defer ld.Close()
	return loadGraph(ctx, ld, threads, assets, edges, ov, sigByResource, reachComplete, verifyExpired, boosted)
}
