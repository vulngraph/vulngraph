// Package supersede carries a re-keyed finding's human state to the finding
// that supersedes it, and records where it went.
//
// A finding's id is derived from its resource, so a resource re-keyed under a
// new id (a distribution package whose release joined its purl, ADR 057)
// raises the same check again under a new finding id. Without a carry-over,
// every suppression, verdict, note and code-fix link a person attached to the
// old finding would be lost, and the new finding would alert as if nobody had
// looked. The copy and its record are one Postgres transaction per pair, so a
// pair is carried exactly once however often a producer re-observes it.
package supersede

import "errors"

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

// Carried counts what one carry-over copied, for the job's log.
type Carried struct {
	Pairs, Suppressions, Verdicts, Notes, AlertStates, Reasoning, CodeFixLinks int64
}

func (c *Carried) add(o Carried) {
	c.Pairs += o.Pairs
	c.Suppressions += o.Suppressions
	c.Verdicts += o.Verdicts
	c.Notes += o.Notes
	c.AlertStates += o.AlertStates
	c.Reasoning += o.Reasoning
	c.CodeFixLinks += o.CodeFixLinks
}

// Links is where a finding went and where it came from.
type Links struct {
	SupersededBy []string
	Supersedes   []string
}
