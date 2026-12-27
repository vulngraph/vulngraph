package graphstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// LoadFromSnapshot attempts to bootstrap the graph from the PVC snapshot file,
// avoiding a full ClickHouse read on startup. Returns nil on success (graph is
// ready and synced=true). Returns ErrSnapshotMissing or ErrSnapshotStale when
// the snapshot is absent or from another schema — callers should fall through to
// SyncFromSources.
//
// A successful load also seeds the load-digest gate from the snapshot header, so
// the follow-up sync a warm start always schedules can take the cheap path when
// ClickHouse still holds what the snapshot holds — without this, every restart
// forced a full rebuild regardless of whether anything had actually changed.
func (s *Service) LoadFromSnapshot(ctx context.Context, signals SignalSource) error {
	return s.runGraphWork(ctx, func(ctx context.Context) error { return s.loadFromSnapshot(ctx, signals) })
}

func (s *Service) loadFromSnapshot(ctx context.Context, signals SignalSource) error {
	s.writerMu.Lock()
	defer s.writerMu.Unlock()
	logger := log.FromContext(ctx)
	start := time.Now()

	// Case 4: restore a pending fidelity-gate refusal that a worker crash
	// wiped from memory before it could reach minRepeatAge, along with its decline
	// streak. Independent of whether the snapshot itself is usable below — a
	// refusal's shape and clock have no SchemaVersion or loading-set dependency, see
	// repo_refusal.go — and must run before any publishedShape call in this
	// function, which deliberately clears this same state for a FRESH decision.
	s.rearmRefusal(ctx)

	if s.snapshotPath == "" {
		return ErrSnapshotMissing
	}
	source, restoreErr := s.restoreSnapshot(ctx)
	snap, err := ReadSnapshot(s.snapshotPath, SchemaVersion)
	if err != nil {
		// The mirror failed (corrupt, unreachable) and there is no local file:
		// say why, rather than reporting a plain missing snapshot.
		if restoreErr != nil && errors.Is(err, ErrSnapshotMissing) {
			return fmt.Errorf("LoadFromSnapshot: %w", restoreErr)
		}
		// Case 1: a SchemaVersion bump makes ReadSnapshot reject the file
		// (ErrSnapshotStale). Layer 2 must still get a baseline here, or the very
		// first post-deploy build — exactly the moment a producer regression is
		// most likely — would go unchecked. The snapshot cannot seed the GRAPH across a version bump (no
		// in-place the graph engine migration). Project its shape onto the current load set
		// so deliberately excluded inventory does not look like lost topology.
		// See ReadSnapshotShapeAnyVersion.
		if errors.Is(err, ErrSnapshotStale) {
			if shape, ok := ReadSnapshotShapeAnyVersion(s.snapshotPath); ok {
				s.fidelity.seedBaseline(shape)
				logger.Info().Msg("graphstore: snapshot schema-stale — armed the fidelity baseline from its shape anyway (case 1)")
			}
		}
		return err // ErrSnapshotMissing or ErrSnapshotStale — caller falls through
	}
	if age := time.Since(snap.BuiltAt); snap.BuiltAt.IsZero() || age > snapshotMaxAge {
		// Serving a days-old topology as if current is worse than a cold rebuild:
		// every consumer reads LastBuiltAt as "how fresh is this graph". Its shape
		// is still the last published one, so it arms the fidelity baseline (as
		// in case 1 above).
		s.fidelity.seedBaseline(shapeOf(snap.Assets, snap.Edges))
		return fmt.Errorf("LoadFromSnapshot: %w: %s snapshot built %s ago (max %s)", ErrSnapshotStale, source, age.Round(time.Second), snapshotMaxAge)
	}

	// Re-query signals — they change frequently and aren't stored in the snapshot.
	// A failed rollup fails the warm start rather than loading every node with
	// zero signals: that graph would read as KEV-free everywhere, and the caller's
	// fallback (a full sync, retried until it succeeds) is the honest alternative.
	var sigByResource map[string]NodeSignals
	if signals != nil {
		sigByResource, err = signals.SignalsByResource(ctx)
		if err != nil {
			return fmt.Errorf("LoadFromSnapshot: signal rollup: %w", err)
		}
		if sigByResource == nil {
			sigByResource = map[string]NodeSignals{}
		}
	}

	snap.Assets = filterEngineAssets(snap.Assets, snap.Edges)
	ov := newReachOverlay(snap.Assets, snap.Edges, snap.ExposureView)
	ov.targetGates = snap.TargetGates

	boosted, bfsErr := computeBoostedScores(ctx, snap.Assets, snap.Edges)
	if bfsErr != nil {
		return fmt.Errorf("LoadFromSnapshot: %w", bfsErr)
	}

	sourceRows := int64(len(snap.Assets) + len(snap.Edges))
	if err := s.replacementHeadroom(ctx, sourceRows); err != nil {
		return err
	}
	newDB, err := s.newEngine()
	if err != nil {
		return fmt.Errorf("LoadFromSnapshot: %w", err)
	}
	ld, err := newDB.Load()
	if err != nil {
		newDB.Close()
		return fmt.Errorf("LoadFromSnapshot: %w", err)
	}
	s.reachComplete.Store(snap.ReachComplete)
	// verifyExpired is nil here on purpose: the fast-boot path from a PVC snapshot
	// deliberately avoids a ClickHouse round trip, and any endpoint misclassified
	// as endpoint_absent instead of endpoint_expired for this one load is corrected
	// within seconds by the background refresh that runs after warm start.
	loadStats, err := loadGraph(ctx, ld, snap.Assets, snap.Edges, ov, sigByResource, snap.ReachComplete, nil, boosted)
	if err != nil {
		ld.Close()
		newDB.Close()
		return fmt.Errorf("LoadFromSnapshot: %w", err)
	}
	s.storeLoadStats(ctx, loadStats)
	ld.Close()

	// COPY has stored the final scores; the snapshot's base observations remain
	// unchanged for digest verification and the next source comparison.
	finals := finalRiskScores(snap.Assets, boosted)
	s.lastScores.Store(&finals)
	size := graphSize{bytes: newDB.MemoryBytes(), sourceRows: sourceRows}

	s.mu.Lock()
	old := s.db
	s.db = newDB
	s.publishNodeTableRows(loadStats.nodeTableRows)
	s.liveSize.Store(&size)
	s.mu.Unlock()
	if old != nil {
		old.Close()
	}

	// Seed the load-digest gate from the header so the follow-up sync can skip
	// its rebuild. The Topo half is verified against a recompute over the loaded
	// content: a mismatch means the digest algorithm changed since the snapshot
	// was written (or the header lies), and seeding it would let the gate skip a
	// rebuild it owes — so seed nothing and let the first sync rebuild (fail open).
	// Scores/Signals come from the recompute: signals are re-queried fresh above,
	// not stored in the snapshot.
	// BFS/COPY errors returned before publication, so every stored score landed.
	if snap.TopoDigest != 0 {
		if dig, digErr := computeLoadDigest(snap.Assets, snap.Edges, ov, sigByResource, snap.ReachComplete); digErr == nil && dig.Topo == snap.TopoDigest {
			s.lastDigest.Store(&dig)
		} else {
			logger.Info().Err(digErr).Msg("graphstore: snapshot digest mismatch — first sync will do a full rebuild")
		}
	}

	s.identityZeroHop.Store(int64(ov.identityDropped))
	adj := buildBlastAdjacency(snap.Assets, snap.Edges, snap.TargetGates)
	s.blastAdj.Store(adj)
	s.setLastHops(ov, snap.ReachComplete, adj.nodeIDs())
	s.reachUntil.Store(reachClaimUntil(snap.ExposureSweptAt))
	s.prewarmSignalCache(sigByResource)
	s.resetSignalBaseline(sigByResource)

	// Record count + build time BEFORE flipping synced, so a concurrent Ready()
	// never observes synced=true with a zero node count.
	s.nodeCount.Store(int64(len(snap.Assets)))
	// The graph is as old as the build that produced the snapshot, not the load.
	s.lastBuiltAt.Store(snap.BuiltAt.UnixNano())
	s.synced.Store(true)
	// Arm the fidelity gate from the snapshot. Without this every restart would
	// leave the gate with no baseline and fail its first sync open — precisely
	// the window a degraded rebuild would slip through. The snapshot IS the last
	// published graph, so its own shape is the correct baseline.
	//
	// edgeFetchComplete is replayed from the record, not assumed: a cold pod can
	// publish (and snapshot) a partial fetch on repeat (checkFidelity), and a
	// snapshot that predates the field reads false — the safe value. The same
	// holds for assetFetchComplete.
	s.edgeFetchComplete.Store(snap.EdgeFetchComplete)
	s.assetFetchComplete.Store(snap.AssetFetchComplete)
	// seedBaseline, not publishedShape: this arms Layer 2's comparison point only.
	// publishedShape would also clear any refusal rearmed above (case 4), but a
	// snapshot load is not a fresh gate decision — a still-open refusal must
	// survive it untouched.
	s.fidelity.seedBaseline(shapeOf(snap.Assets, snap.Edges))
	logger.Info().
		Dur("elapsed", time.Since(start)).
		Int("assets", len(snap.Assets)).
		Int("edges", len(snap.Edges)).
		Int("boosted", len(boosted)).
		Str("snapshot_source", source).
		Dur("snapshot_age", time.Since(snap.BuiltAt)).
		Str("snapshot_built_at", snap.BuiltAt.Format(time.RFC3339)).
		Msg("graphstore: loaded from snapshot (skipped ClickHouse read)")
	return nil
}

// WithSnapshotMirror copies every written snapshot to m and restores from it at
// boot, so a replacement task without the local file still warm-starts.
func (s *Service) WithSnapshotMirror(m SnapshotMirror) *Service {
	s.snapshotMirror = m
	return s
}

// refusalStore persists the fidelity gate's pending refusal (repo_refusal.go).
type refusalStore interface {
	LoadRefusal(ctx context.Context) (refusalRecord, bool, error)
	SaveRefusal(ctx context.Context, rec refusalRecord) error
	ClearRefusal(ctx context.Context) error
}

// WithRefusalStore persists the fidelity gate's pending refusal in r (case 4).
func (s *Service) WithRefusalStore(r refusalStore) *Service {
	s.refusals = r
	return s
}

// refusalStoreTimeout bounds each refusal read or write: they run under the
// writer lock, and a stalled Postgres must not stall the graph build.
const refusalStoreTimeout = 5 * time.Second

// rearmRefusal restores a persisted pending refusal. A failed read fails OPEN
// into "nothing pending": losing a real refusal costs one sweep (refused again,
// repeat clock restarted), never a false publish.
func (s *Service) rearmRefusal(ctx context.Context) {
	if s.refusals == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, refusalStoreTimeout)
	defer cancel()
	rec, ok, err := s.refusals.LoadRefusal(rctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("graphstore: could not read the pending fidelity refusal — treating none as pending (case 4)")
		return
	}
	if ok {
		s.fidelity.rearmRefusal(rec)
	}
}

func (s *Service) saveRefusal(ctx context.Context, rec refusalRecord) {
	if s.refusals == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, refusalStoreTimeout)
	defer cancel()
	if err := s.refusals.SaveRefusal(rctx, rec); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("graphstore: failed to persist the fidelity-gate refusal — a crash before the next sweep would restart the repeat clock (case 4)")
	}
}

// clearRefusal drops the persisted refusal once the gate publishes, so a
// resolved refusal is never replayed into a later, unrelated restart.
func (s *Service) clearRefusal(ctx context.Context) {
	if s.refusals == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, refusalStoreTimeout)
	defer cancel()
	if err := s.refusals.ClearRefusal(rctx); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("graphstore: failed to clear the persisted fidelity refusal — the next boot may rearm a resolved refusal")
	}
}

// restoreSnapshot brings the mirror's latest snapshot to the local path and
// returns where the file LoadFromSnapshot is about to read came from. A mirror
// failure leaves the local file as it was and is returned, so the caller can
// still use a local file or report why there is none.
func (s *Service) restoreSnapshot(ctx context.Context) (string, error) {
	if s.snapshotMirror == nil {
		return snapshotSourceLocal, nil
	}
	rctx, cancel := context.WithTimeout(ctx, snapshotRestoreTimeout)
	defer cancel()
	source, err := s.snapshotMirror.Restore(rctx, s.snapshotPath)
	switch {
	case err == nil:
		return source, nil
	case errors.Is(err, ErrSnapshotMissing):
		log.FromContext(ctx).Info().Err(err).Msg("graphstore: no snapshot published to the mirror")
		return snapshotSourceLocal, nil
	default:
		log.FromContext(ctx).Warn().Err(err).Msg("graphstore: snapshot restore from the mirror failed — using the local snapshot if there is one")
		return snapshotSourceLocal, err
	}
}

// publishSnapshot copies the snapshot just written to the mirror. Best-effort,
// like the local write: the graph is already live, and a failed publish only
// means a replacement task rebuilds from ClickHouse.
func (s *Service) publishSnapshot(ctx context.Context, snap GraphSnapshot) {
	if s.snapshotMirror == nil {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, snapshotPublishTimeout)
	defer cancel()
	info := SnapshotInfo{SchemaVersion: snap.SchemaVersion, BuiltAt: snap.BuiltAt, Assets: len(snap.Assets), Edges: len(snap.Edges)}
	if err := s.snapshotMirror.Publish(pctx, s.snapshotPath, info); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("graphstore: snapshot publish to the mirror failed — a replacement task rebuilds from ClickHouse until a later build publishes")
	}
}
