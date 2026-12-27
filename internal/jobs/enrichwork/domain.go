// Package enrichwork owns bounded, durable finding invalidations. River owns
// execution and retry; pending revisions prevent a running batch from consuming
// a later invalidation. Scoring remains in the application's enrichment worker.
package enrichwork

import (
	"errors"
	"time"
)

const (
	Shards          = 64
	PageRows        = 128
	MaxRequestRows  = 1024
	MaxRequestBytes = 1 << 20
	maxShardRows    = 512
	maxShardBytes   = 1 << 20
)

// Routine work (drift, re-enrichment: any priority after the default) may
// fill a shard only to these limits. The rest is reserved for fresh changes
// at the default priority, so a re-enrichment backlog can never refuse the
// admission of a finding that just changed.
const (
	routineShardRows  = maxShardRows * 3 / 4
	routineShardBytes = maxShardBytes * 3 / 4
)

// shardLimits are the rows and bytes work at priority may fill a shard to.
func shardLimits(priority int) (rows, bytes int32) {
	if priority > 1 {
		return routineShardRows, routineShardBytes
	}
	return maxShardRows, maxShardBytes
}

var ErrFull = errors.New("enrichwork: pending capacity exhausted")

type Input struct {
	ID     string
	Source string
	// ChangedAt is when the cloud change behind this invalidation happened,
	// in unix milliseconds; 0 is no known change. It is carried only to
	// measure change-to-finding latency and never affects scoring or order.
	ChangedAt int64
	// RunID is the sync run (its River job id) whose change origin ChangedAt
	// is, Origin that origin's kind (cloudtrail, webhook or OriginSync) and
	// ConnectorID the run's connector; zero when none. They move with
	// ChangedAt: whichever change is kept (preferChange), all four are.
	RunID       int64
	Origin      string
	ConnectorID string
}

// OriginSync is the origin kind of a sync's own start: it measures the
// pipeline, not the time since a change, so any measured origin is kept over
// it (obs.ChangeOriginSync names the same kind).
const OriginSync = "sync"

// changeRank orders the change an input carries: a measured origin (a
// CloudTrail write, a webhook; a pending row from before origin kinds, which
// was a CloudTrail one) over a sync's own start over none.
func changeRank(in Input) int {
	switch {
	case in.ChangedAt <= 0:
		return 0
	case in.Origin == OriginSync:
		return 1
	default:
		return 2
	}
}

// preferChange reports whether a's change is kept over b's: the better kind,
// then the earlier change of the same kind. A periodic sync's start must not
// hide the CloudTrail write a later sync measures, or the cloudtrail latency
// loses its slowest samples; and a later write of the same kind must not
// shorten the latency measured from an earlier one.
func preferChange(a, b Input) bool {
	ra, rb := changeRank(a), changeRank(b)
	if ra != rb {
		return ra > rb
	}
	return ra > 0 && a.ChangedAt < b.ChangedAt
}

// withChangeOf is in carrying src's change.
func withChangeOf(in, src Input) Input {
	in.ChangedAt, in.RunID, in.Origin, in.ConnectorID = src.ChangedAt, src.RunID, src.Origin, src.ConnectorID
	return in
}

type Pending struct {
	Input
	Revision int64
}

// ShardBacklog is one shard's pending work at one read.
type ShardBacklog struct {
	Shard int16
	Rows  int64
	// OldestAge is how long the shard's oldest pending row has waited since
	// its first admission, on the database's clock.
	OldestAge time.Duration
}

// Backlog is the pending work across every shard at one read. No pending rows
// is a measured empty backlog: zero rows, zero age. A failed read never yields
// one; Repo.Backlog returns the error instead.
type Backlog struct {
	Rows      int64
	OldestAge time.Duration
	// Shards holds only shards with pending rows, in shard order.
	Shards []ShardBacklog
}

// LaneBacklogs is the pending work of each batch lane at one read: Fresh is
// what the enrich lane drains, Rescore what the re-score wave's lane drains.
type LaneBacklogs struct {
	Fresh, Rescore Backlog
}

// shardBacklog measures one shard: the age runs from its oldest first
// admission to readAt. A clock step that puts the admission after the read is
// clamped to zero rather than reported as a negative wait.
func shardBacklog(shard int16, rows int64, oldestAdmittedAt, readAt time.Time) ShardBacklog {
	return ShardBacklog{Shard: shard, Rows: rows, OldestAge: max(readAt.Sub(oldestAdmittedAt), 0)}
}

// newBacklog totals shards: the rows are their sum, and the age is the oldest
// shard's, since the oldest admission anywhere is the work waiting longest.
func newBacklog(shards []ShardBacklog) Backlog {
	b := Backlog{Shards: shards}
	for _, s := range shards {
		b.Rows += s.Rows
		b.OldestAge = max(b.OldestAge, s.OldestAge)
	}
	return b
}

// shardFor must remain stable across versions and processes. IDs already include
// their producer identity; Source is a read-pruning hint, not an ownership key.
func shardFor(id string) int16 {
	var h uint64 = 14695981039346656037
	for i := range len(id) {
		h = (h ^ uint64(id[i])) * 1099511628211
	}
	return int16(h % Shards)
}
