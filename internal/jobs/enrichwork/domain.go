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

var ErrFull = errors.New("enrichwork: pending capacity exhausted")

type Input struct {
	ID     string
	Source string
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
