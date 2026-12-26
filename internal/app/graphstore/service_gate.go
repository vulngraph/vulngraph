package graphstore

import (
	"context"
	"errors"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// LoadSetSafetyInterval is the longest the worker goes without reading the
// whole load set, whatever the load-set marker says.
//
// The marker (internal/app/loadset) records writes. It cannot record a row that
// leaves the load set because its liveness stamp crossed a window with no
// writer involved: an edge 48h after its producer stopped re-stamping it
// (graphschema.EdgeFreshnessCond), an ephemeral asset 72h behind the newest pod
// (asset.EphemeralLivenessCond), and rows the assets and asset_annotations
// table TTLs remove. Only a load notices those.
//
// Before the marker a load ran after every 30-minute sweep, so such a row was
// served for at most one sweep interval past its window. Now it is served for
// at most this interval plus one sweep. Two hours is the default connector
// SYNC_INTERVAL, which is the precision a liveness stamp has anyway: a row's
// stamp only advances once per sync, so its age-out instant already floats by
// that much. It is also 1/24 of the shortest window, and still removes three
// of every four whole-estate reads when nothing changes.
//
// A restart is not covered by this interval and does not need to be: the
// loaded version is process state, so the first sync after a start always
// reads the load set.
const LoadSetSafetyInterval = 2 * time.Hour

// syncPathUnread is the sync path of a sweep that did not read the load set
// because the marker showed no write since the last read.
const syncPathUnread = "unread"

// LoadSetMarker reports the load-set marker. The worker wiring adapts
// *loadset.Service to it.
type LoadSetMarker interface {
	// LoadSetState returns the marker version, whether any write intent is
	// open (a write in flight, or one whose writer died before completing), and
	// when it was read on the marker store's clock.
	LoadSetState(ctx context.Context) (version uint64, writesOpen bool, readAt time.Time, err error)
}

// SyncIfLoadSetChanged is the worker's sync entry point. It reads the marker
// and then either refreshes the finding signals in place (nothing was written
// to the load set since it was last read) or hands off to SyncFromSources,
// which reads the load set and decides rebuild-vs-refresh from its digest.
//
// The cheap path needs all of:
//   - a load already happened in this process;
//   - the marker version equals the one read before that load;
//   - no write intent is open;
//   - that load is younger than LoadSetSafetyInterval.
//
// Anything else, including an unreadable marker, takes the full path: unknown
// is not unchanged.
//
// What the cheap path leaves untouched is exactly what cannot have moved: every
// asset row, edge, asset risk score (finding-risk generation and package risk
// included) is load-set content, and each of their writers moves the marker.
// Finding signals are not load-set content; RefreshSignals re-reads them.
//
// It logs the marker version it starts from and the version the graph holds
// when it finishes, so a sync run's writes (which move the marker) can be
// traced to the rebuild that served them.
func (s *Service) SyncIfLoadSetChanged(ctx context.Context, marker LoadSetMarker, assets AssetSource, edges EdgeSource, signals SignalSource) (err error) {
	start := time.Now()
	logger := log.FromContext(ctx)
	version, writesOpen, readAt, markerErr := marker.LoadSetState(ctx)
	if markerErr != nil {
		logger.Warn().Err(markerErr).Msg("graphstore: load-set marker unreadable — reading the load set")
		version, readAt = 0, time.Time{}
	}
	full := markerErr != nil || !s.loadSetUnchanged(version, writesOpen, start)
	logger.Info().Uint64("load_set_version", version).Bool("writes_open", writesOpen).Bool("reads_load_set", full).
		Msg("graphstore: graph rebuild started")
	defer func() {
		ev := logger.Info()
		if err != nil {
			ev = logger.Warn().Err(err)
		} else {
			s.syncReadAt.Store(unixNanos(readAt))
		}
		ev.Uint64("load_set_version", s.lastLoadVersion.Load()).Dur("elapsed", time.Since(start)).
			Msg("graphstore: graph rebuild finished")
	}()
	if full {
		return s.SyncFromSources(ctx, version, assets, edges, signals)
	}
	err = s.RefreshSignals(ctx, signals)
	if errors.Is(err, errSignalRefreshTooLarge) {
		// Nothing was written. The full path rebuilds with the new signals.
		return s.SyncFromSources(ctx, version, assets, edges, signals)
	}
	if err != nil {
		// A failed signal write drops the latched digest so that the next sync
		// rebuilds. Forget the loaded version too, or the next sync would come
		// back here instead of reaching that rebuild.
		s.lastLoadVersion.Store(0)
		return err
	}
	// The graph is current, so the freshness gauge must say so. lastLoadAt is
	// NOT advanced: the safety interval counts from the last real read.
	s.lastBuiltAt.Store(time.Now().UnixNano())
	// No writer moved the load set since an empty load: this is the same empty
	// graph a second time, an empty estate rather than a blip (the digest
	// no-op path in SyncFromSources sets it the same way).
	s.emptyConfirmed.Store(s.nodeCount.Load() == 0)
	s.recordSyncPath(syncPathUnread, time.Since(start))
	return nil
}

// loadSetUnchanged reports whether the load set provably holds what the graph
// was last loaded from.
func (s *Service) loadSetUnchanged(version uint64, writesOpen bool, now time.Time) bool {
	loaded := s.lastLoadVersion.Load()
	if loaded == 0 || version != loaded || writesOpen {
		return false
	}
	return now.Sub(time.Unix(0, s.lastLoadAt.Load())) < LoadSetSafetyInterval
}

// recordLoad notes that the whole load set was just read and is what the graph
// now holds. version is the marker version read before that read; 0 (unknown)
// keeps the previous one, which stays correct: it was read before an earlier
// load, so it still predates this one.
func (s *Service) recordLoad(version uint64) {
	if version != 0 {
		s.lastLoadVersion.Store(version)
	}
	s.lastLoadAt.Store(time.Now().UnixNano())
}
