// Package worklimit controls admission to memory-intensive worker operations.
// Reservations and pressure checks reduce overload; they are not allocator limits.
package worklimit

import (
	"errors"
	"time"
)

// ErrDeferred means work has not completed and must remain durably pending.
var ErrDeferred = errors.New("worker capacity: work deferred")

// ErrNoHeadroom marks a deferral that repeating cannot fix soon: memory
// headroom was refused or memory pressure cancelled the work. It always
// accompanies ErrDeferred. Callers that would otherwise snooze forever use it
// to let their retry limit apply instead.
var ErrNoHeadroom = errors.New("worker capacity: not enough memory headroom")

type Class string

const (
	Sync   Class = "sync"
	Enrich Class = "enrich"
	// Decide is the LLM-bound decision job: it mostly waits on the network
	// and holds little memory. It counts against its own slot limit, so the
	// many enrichment-class kinds cannot keep it waiting, and charges a
	// smaller allowance than other light work.
	Decide Class = "decide"
	// Rescore is a re-score wave's batch: light work like Enrich, counted
	// against its own slot limit, so a wave sharing a process with
	// change-driven enrichment never takes one of that work's slots.
	Rescore   Class = "rescore"
	Correlate Class = "correlate"
	Graph     Class = "graph"
	Bulk      Class = "bulk"
)

// Status is a point-in-time capacity observation, not a freshness measurement.
// Unknown telemetry must never be presented as an idle, unconstrained worker.
type Status struct {
	State             string    `json:"state"`
	Reason            string    `json:"reason"`
	ObservedAt        time.Time `json:"observed_at"`
	LimitedSince      time.Time `json:"limited_since,omitzero"`
	MemoryLimitBytes  int64     `json:"memory_limit_bytes"`
	MemoryUsedBytes   int64     `json:"memory_used_bytes"`
	RequiredFreeBytes int64     `json:"required_free_bytes"`
	CPUQuota          float64   `json:"cpu_quota"`
	CPUKnown          bool      `json:"cpu_known"`
	CPUUtilization    float64   `json:"cpu_utilization"`
	SyncConcurrency   int       `json:"sync_concurrency"`
	EnrichConcurrency int       `json:"enrich_concurrency"`
	Deferred          uint64    `json:"deferred"`
	// Waiting is the admissions waiting in process right now, for a slot, a
	// turn or headroom. Deferred does not count them.
	Waiting int `json:"waiting"`
	// MeasuredElsewhere marks an unknown reading that is unknown by design:
	// the answering process runs no sync or enrich work, so those lanes'
	// capacity is measured by the processes that run them. It is no alarm,
	// and never a reading that they keep up.
	MeasuredElsewhere bool `json:"measured_elsewhere,omitempty"`
}

// Sample includes the whole container, including native allocations and the
// active file cache. MemoryUsed is the working set (readCgroup): the kernel
// reclaims inactive file cache before it OOM-kills, so that cache is headroom.
// CPUTime is cumulative container CPU usage, not elapsed wall time.
type Sample struct {
	At          time.Time
	MemoryLimit int64
	MemoryUsed  int64
	CPUQuota    float64
	CPUTime     time.Duration
	MemoryKnown bool
	CPUKnown    bool
}
