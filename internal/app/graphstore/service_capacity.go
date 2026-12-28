package graphstore

import (
	"context"
	"math"
	"time"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// WorkCapacity is shared with the worker's queues, including graph startup and
// snapshot paths that are not River jobs. Configure it before starting work.
type WorkCapacity interface {
	Run(context.Context, worklimit.Class, func(context.Context) error) error
	CheckHeadroom(context.Context, int64) error
	Status() worklimit.Status
}

func (s *Service) WithWorkCapacity(capacity WorkCapacity) *Service {
	s.capacity = capacity
	return s
}

// WorkerCapacityUnknown is the worker_capacity state of a reading that cannot
// be made here.
const WorkerCapacityUnknown = "unknown"

// capacityElsewhereReason says why an engine-only process reports no worker
// capacity.
const capacityElsewhereReason = "this graph engine admits no sync or enrich work, so its own memory and slots say nothing " +
	"about the lanes that do; their capacity is not read here"

// WithCapacityElsewhere marks a process that admits no worker work (GRAPH_LANES
// is the engine alone). Its capacity still guards graph rebuilds, but
// GraphHealth reports worker_capacity as unknown: the engine's idle slots,
// zero deferred and zero waiting would read as lanes that are keeping up when
// the sync and enrich pools may be throttled.
func (s *Service) WithCapacityElsewhere() *Service {
	s.capacityElsewhere = true
	return s
}

// workerCapacity is GraphHealth's worker_capacity: nil with no capacity
// configured, unknown on an engine-only process.
func (s *Service) workerCapacity() *worklimit.Status {
	switch {
	case s.capacityElsewhere:
		return &worklimit.Status{State: WorkerCapacityUnknown, Reason: capacityElsewhereReason, ObservedAt: time.Now(), MeasuredElsewhere: true}
	case s.capacity != nil:
		status := s.capacity.Status()
		return &status
	}
	return nil
}

// WithRefreshInterval records the correlate cadence: every sweep rebuilds the
// graph or stamps it current, so a build older than that has missed sweeps.
// Safe to call while serving.
func (s *Service) WithRefreshInterval(d time.Duration) *Service {
	s.refreshInterval.Store(int64(d))
	return s
}

func (s *Service) runGraphWork(ctx context.Context, work func(context.Context) error) error {
	if s.capacity == nil {
		return work(ctx)
	}
	return s.capacity.Run(ctx, worklimit.Graph, work)
}

// replacementHeadroom checks that a replacement graph built from sourceRows
// asset and edge rows fits beside the serving one, which stays alive until the
// swap. The controller separately leaves a container margin. This is a
// preflight on the finished graph's size, not an upper bound on the build's
// peak memory.
func (s *Service) replacementHeadroom(ctx context.Context, sourceRows int64) error {
	if s.capacity == nil {
		return ctx.Err()
	}
	return s.capacity.CheckHeadroom(ctx, estimateReplacementBytes(s.liveSize.Load(), sourceRows, s.replacementBytes))
}

// graphSize is a published graph's measured heap footprint
// (GraphEngine.MemoryBytes) and the asset plus edge rows it was built from.
type graphSize struct {
	bytes      int64
	sourceRows int64
}

// estimateReplacementBytes is the memory a replacement graph built from
// incomingRows source rows is expected to take: the live graph's measured size
// scaled by the row ratio. With no measurement to scale (nothing published, an
// unmeasured or empty live graph) it is coldBytes (GRAPH_MEMORY_MB), and with
// no incoming row count it is the live size: an unknown is never 0 bytes.
func estimateReplacementBytes(live *graphSize, incomingRows, coldBytes int64) int64 {
	if live == nil || live.bytes <= 0 || live.sourceRows <= 0 {
		return coldBytes
	}
	if incomingRows <= 0 {
		return live.bytes
	}
	est := float64(live.bytes) * float64(incomingRows) / float64(live.sourceRows)
	if est >= math.MaxInt64 {
		return math.MaxInt64
	}
	return max(int64(est), 1)
}

// ReplacementEstimate is the memory the next replacement graph is expected to
// take at the live graph's own row count: its measured size, or the configured
// budget while nothing is measured. Admission reserves at least this much for
// a graph phase.
func (s *Service) ReplacementEstimate() int64 {
	return estimateReplacementBytes(s.liveSize.Load(), 0, s.replacementBytes)
}
