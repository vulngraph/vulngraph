// Package enrichwork owns bounded, durable finding invalidations. River owns
// execution and retry; pending revisions prevent a running batch from consuming
// a later invalidation. Scoring remains in the application's enrichment worker.
package enrichwork

import "errors"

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
}

type Pending struct {
	Input
	Revision int64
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
