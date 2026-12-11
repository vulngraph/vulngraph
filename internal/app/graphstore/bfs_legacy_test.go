package graphstore

// Historical post-COPY writer retained only as a behavioral comparison for
// score routing/failure tests. Production COPY receives final scores directly.
import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// propagateRisk runs BFS risk propagation over db in two phases and returns the
// boosted scores keyed by node id (so the caller can stash them for the score
// digest — the post-BFS value lives only in Ladybug, which serves it):
//
//  1. Read phase (parallel, 8 goroutines, zero Ladybug I/O): compute BFS boosts
//     using a pure in-memory adjacency index built from the edges already loaded
//     by SyncFromSources.
//  2. Write phase (single connection): apply all score updates with one batched
//     UNWIND per label in bfsScoreLabels. Ladybug only allows one writer at a time.
//
// db is the not-yet-published rebuild target, so no swap lock is needed.
//
// The second return reports whether every score reached the graph. This must not
// be treated as best-effort: the caller stashes these boosts in lastScores and
// seeds lastDigest from them, so recording a boost the graph never received
// would make every later sweep believe the live value already matches and skip
// repairing it. The caller must treat !ok as "stash nothing, seed nothing" and
// fall open into a full rebuild.
//
// An error means the read phase did not finish (computeBoostedScores), so the
// rebuild target holds base scores for nodes the BFS never reached. The caller
// must not publish it: the previous graph and its scores keep serving.
func legacyPropagateRisk(ctx context.Context, db *ladybugDB, assets []asset.Asset, edges []asset.Edge) (map[string]uint8, bool, error) {
	if db == nil || len(assets) == 0 {
		return map[string]uint8{}, true, nil
	}
	logger := log.FromContext(ctx)

	boosted, err := computeBoostedScores(ctx, assets, edges)
	if err != nil {
		return nil, false, fmt.Errorf("propagateRisk: %w", err)
	}
	if len(boosted) == 0 {
		// Nothing to write, so nothing can fail to write.
		return boosted, true, nil
	}

	// Write phase: single write connection, one batched UNWIND SET per label — each
	// row routed to its own label via NodeLabelFor (the same rule finalRiskScores
	// and refreshScores partition by) rather than sent to every statement and
	// filtered by MATCH, which would be four full passes over the boost set.
	rowsByLabel, _, rowErr := scoreRowsByLabel(assets, func(id string) (int32, bool) {
		s, ok := boosted[id]
		return int32(s), ok
	}, 0)
	if rowErr != nil {
		// Unreachable with an uncapped call, and reported as "not applied" rather
		// than ignored so a future cap here cannot silently drop every score.
		logger.Warn().Err(rowErr).Msg("graphstore: bfs score rows not built")
		return boosted, false, nil
	}

	wc, err := db.newWriteConn()
	if err != nil {
		logger.Warn().Err(err).Msg("graphstore: bfs write conn failed")
		return boosted, false, nil
	}
	defer wc.Close()

	applied := true
	for _, label := range bfsScoreLabels {
		rows := rowsByLabel[label]
		if len(rows) == 0 {
			continue
		}
		if _, err := unwindInsert(wc, setColumnsQuery(label, scoreCols), rows); err != nil {
			logger.Warn().Err(err).Str("label", label).Msg("graphstore: bfs score update failed")
			applied = false
		}
	}
	return boosted, applied, nil
}
