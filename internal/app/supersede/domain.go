// Package supersede carries a re-keyed finding's human state to the finding
// that supersedes it, and records where it went.
//
// A finding's id is derived from its resource, so a resource re-keyed under a
// new id (a distribution package whose release joined its purl, ADR 057)
// raises the same check again under a new finding id. Without a carry-over,
// every suppression, verdict, note and code-fix link a person attached to the
// old finding would be lost, and the new finding would alert as if nobody had
// looked.
//
// Each owning domain copies its own rows (an idempotent CarryFrom on its
// repo: suppress, govern, note, enrichcache, reasoncache, codefix); this
// package orchestrates them and records the pair last, so a recorded pair is
// one whose state was carried in full, and a pair that failed part-way is
// simply carried again.
package supersede

import (
	"errors"
	"time"
)

// ErrInvalidPair is a pair with an empty id, or the same id on both sides.
var ErrInvalidPair = errors.New("supersede: invalid pair")

// Pair is one supersession: New is raised for the same check, on the re-keyed
// resource, as Old. A resource shared before the re-key (one package node for
// two distribution releases) splits into one pair per new finding.
type Pair struct {
	OldID string
	NewID string
}

func (p Pair) valid() bool { return p.OldID != "" && p.NewID != "" && p.OldID != p.NewID }

// Recorded is a carried pair and the old finding's first detection.
type Recorded struct {
	Pair
	OldFirstSeen time.Time
}

// Carried counts what one carry-over copied, per carrier, for the job's log.
type Carried struct {
	Pairs int
	Rows  map[string]int64
}

// Failure is a pair whose carry failed: it stays unrecorded, so the next
// carry tries it again.
type Failure struct {
	Pair Pair
	Err  error
}

// Links is where a finding went and where it came from.
type Links struct {
	SupersededBy []string
	Supersedes   []string
}
