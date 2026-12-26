// Package loadset is the durable "the graph load set changed" marker.
//
// The load set is everything a graph engine rebuild reads from ClickHouse: asset
// rows, graph edges, the finding-risk generation and package risk. Reading it
// is the expensive half of a rebuild, so the graph worker reads it only when
// this marker says something may have changed.
//
// The invariant: every write that may change load-set content records an
// intent in Postgres BEFORE its first ClickHouse row and bumps the version
// AFTER its last. The worker takes its cheap path only when the version equals
// the one it read before its last successful load AND no intent is open.
//
// Both halves are needed because a ClickHouse write cannot join a Postgres
// transaction:
//   - Bump after, not before: a worker that loads while the write is running
//     sees part of it. The later bump makes it load again. A bump before the
//     write would let that worker record the new version over a partial load.
//   - Intent before: a writer that dies between its write and its bump never
//     bumps. Its intent stays open, so the worker keeps loading (what it did
//     every sweep before this marker existed) until the same writer completes
//     a later run or the intent is reaped. A crash therefore costs extra
//     loads and never a missed one.
//
// A writer that proves its rows are identical to the ones it wrote last (a
// restamp: same digest as its last complete write, no other run of the same key
// in between) records nothing and does not bump. That is the whole gain, and
// its limits are stated on Service.Begin. Such a writer may also leave the
// write out; Row.WrittenAt is what tells it how old the stored rows are.
//
// The marker cannot see rows that leave the load set by ageing out of a
// liveness window, because no writer is involved. graphstore.LoadSetSafetyInterval
// bounds that with an unconditional load.
package loadset

import (
	"errors"
	"time"
)

// ErrNoVersion means the version row is missing: the migration that seeds it
// has not run.
var ErrNoVersion = errors.New("loadset: version row missing")

// State is what the graph worker's gate reads.
type State struct {
	// Version moves on every completed write that may have changed content.
	Version uint64
	// WritesOpen reports an intent with no completed write yet: a write in
	// flight, or one whose writer died.
	WritesOpen bool
	// ReadAt is when the state was read, on the database clock.
	ReadAt time.Time
}

// Row is one writer's stored state.
type Row struct {
	// Token names the run that opened the row last.
	Token string
	Open  bool
	// Overlapped is set when another run of the same key was open during this
	// one, so the rows in ClickHouse may be a mix of both.
	Overlapped bool
	// Digest fingerprints the rows the last complete, unshared run wrote. Nil
	// means unknown.
	Digest []byte
	// Seq is the highest source version acknowledged for the key (0 = unused).
	Seq uint64
	// OpenedAt is when a run of the key last began, restamps included.
	OpenedAt time.Time
	// WrittenAt is when the run that put the rows Digest describes into
	// ClickHouse began, so every liveness stamp of those rows is at or after it
	// (less the moment between a caller reading its clock and Begin). A restamp
	// that only claims the rows does not move it. Zero means unknown.
	WrittenAt time.Time
}

// Change is what one transaction applies to a writer row and the version.
type Change struct {
	// Row, when set, replaces the stored row.
	Row *Row
	// Delete removes the stored row.
	Delete bool
	// InvalidateAll forgets every stored digest and marks every open run
	// overlapped, so no writer can claim a restamp against rows this write may
	// have removed.
	InvalidateAll bool
	// Bump moves the version.
	Bump bool
}

// Write is one writer's handle between Begin and End.
type Write struct {
	key    string
	token  string
	digest []byte
	begun  time.Time
	once   bool
	// Restamp means the rows about to be written equal the last complete write
	// of this key: nothing was recorded, and End only confirms that stayed true.
	Restamp bool
	// WrittenAt is, for a restamp, the stored Row.WrittenAt: how old the
	// liveness stamps are that the key's rows carry in ClickHouse.
	WrittenAt time.Time
	// Superseded means a newer source version was already acknowledged for this
	// key: the caller must not write.
	Superseded bool
}
