package govern

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/pkg/concurrent"
)

// maxScanWindows bounds how many windows of pendingScanLimit decisions one
// queue read examines while it fills its page. Decisions a standing verdict
// covers, or whose finding is no longer open, are dropped before the cap, so
// a window can keep fewer than it read; past this bound the scan stops and
// says where to resume.
const maxScanWindows = 5

// pendingScan is what one queue read took from the pending decisions.
type pendingScan struct {
	// entries are the decisions still awaiting a verdict, in scan order, at
	// most pendingScanLimit of them.
	entries []reasoncache.Entry
	byID    map[string]finding.Finding
	// read counts the decisions examined, kept or dropped.
	read int
	// cut: decisions remain after the last one examined, from next.
	cut  bool
	next reasoncache.ScanKey
}

// scanPending reads the pending decisions of actionClass ("" for every class)
// after after, in the store's scan order (action class, then urgency, then
// oldest first), and keeps those still awaiting a verdict until
// pendingScanLimit are kept, the decisions run out, or maxScanWindows windows
// were examined. A decision re-decided while the scan reads (Decide writes a
// new queue priority and decision time) can move past the window boundary
// and be read again; it is kept once.
func (s *Service) scanPending(ctx context.Context, actionClass string, after reasoncache.ScanKey, lookup func(context.Context, []string) ([]finding.Finding, error)) (pendingScan, error) {
	out := pendingScan{byID: map[string]finding.Finding{}}
	seen := map[string]bool{}
	for window := 1; ; window++ {
		batch, err := s.pending.ListPending(ctx, reasoncache.PendingQuery{Limit: pendingScanLimit + 1, ActionClass: actionClass, After: after})
		if err != nil {
			return pendingScan{}, fmt.Errorf("scanPending: %w", err)
		}
		// One row past the window says more remain, whatever the count, read
		// apart from the scan, says: decisions can be resolved between the two.
		more := len(batch) > pendingScanLimit
		if more {
			batch = batch[:pendingScanLimit]
		}
		keep, err := s.stillPending(ctx, batch, out.byID, lookup)
		if err != nil {
			return pendingScan{}, fmt.Errorf("scanPending: %w", err)
		}
		for i, e := range batch {
			if len(out.entries) == pendingScanLimit {
				out.cut, out.next = true, batch[i-1].ScanKey()
				return out, nil
			}
			out.read++
			if keep[e.FindingID] && !seen[e.FindingID] {
				seen[e.FindingID] = true
				out.entries = append(out.entries, e)
			}
		}
		if !more {
			return out, nil
		}
		after = batch[len(batch)-1].ScanKey()
		if len(out.entries) == pendingScanLimit || window == maxScanWindows {
			out.cut, out.next = true, after
			return out, nil
		}
	}
}

// stillPending reports which of batch still await a verdict, and adds their
// findings to byID. A verdict holds only while the finding's context is
// unchanged: if the fingerprint has moved since the verdict (worsened — new
// exposure/KEV/privesc, a score-band shift), the standing verdict no longer
// applies and the finding re-surfaces.
//
// A decision on a finding that is no longer open is dropped too: a finding
// resolved since (fixed, its resource deleted) or gone from the store leaves
// nothing to approve, and its decision must not count toward a cluster's
// size, its worst score or the verdicts Home asks for. A threat detection
// stays until a person gives a verdict (stillAsks): the detector archiving or
// expiring it says nothing about whether the activity was dealt with.
//
// It writes nothing: a queue priority stamped mid-scan would move the row
// behind the scan's own cursor (BackfillQueuePriorities stamps them instead).
func (s *Service) stillPending(ctx context.Context, batch []reasoncache.Entry, byID map[string]finding.Finding, lookup func(context.Context, []string) ([]finding.Finding, error)) (map[string]bool, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	ids := make([]string, len(batch))
	for i, e := range batch {
		ids[i] = e.FindingID
	}
	var (
		resolved   map[string]string
		findings   []finding.Finding
		superseded map[string]bool
	)
	err := concurrent.Reads(ctx,
		func(ctx context.Context) (err error) {
			resolved, err = s.verdicts.ResolvedFingerprints(ctx, ids)
			return err
		},
		func(ctx context.Context) (err error) {
			findings, err = lookup(ctx, ids)
			return err
		},
		func(ctx context.Context) error {
			superseded = s.supersededOf(ctx, ids)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("stillPending: %w", err)
	}
	found := make(map[string]finding.Finding, len(findings))
	for _, f := range findings {
		found[f.ID] = f
	}
	keep := make(map[string]bool, len(batch))
	for _, e := range batch {
		f, ok := found[e.FindingID]
		if fp, ok := resolved[e.FindingID]; ok && boundTo(fp, e) {
			continue
		}
		if !ok || !stillAsks(f) || superseded[e.FindingID] {
			continue
		}
		keep[e.FindingID] = true
		byID[f.ID] = f
	}
	return keep, nil
}

// backfillBatch is how many decisions BackfillQueuePriorities stamps per
// round: one findings read each.
const backfillBatch = 500

// BackfillQueuePriorities records the queue priority of every pending
// decision written before it was recorded (migration 00076), from its
// finding, and MissingFindingQueuePriority for one whose finding is no longer
// stored, so it reads last rather than first forever. It writes only a
// priority that is not recorded yet, so it is safe to run twice or beside
// Decide; the worker runs it at startup. It returns how many it stamped. A
// decision it moves can be read again by a queue paged across the stamp,
// as one a concurrent re-decide moves can.
func (s *Service) BackfillQueuePriorities(ctx context.Context) (int, error) {
	stamped := 0
	for {
		ids, err := s.pending.ListUnprioritized(ctx, backfillBatch)
		if err != nil {
			return stamped, fmt.Errorf("BackfillQueuePriorities: %w", err)
		}
		if len(ids) == 0 {
			return stamped, nil
		}
		findings, err := s.findings.ByIDs(ctx, ids)
		if err != nil {
			return stamped, fmt.Errorf("BackfillQueuePriorities: %w", err)
		}
		priorities := make(map[string]int, len(ids))
		for _, id := range ids {
			priorities[id] = reasoncache.MissingFindingQueuePriority
		}
		for _, f := range findings {
			if _, asked := priorities[f.ID]; asked {
				priorities[f.ID] = respond.QueuePriority(f)
			}
		}
		if err := s.pending.SetQueuePriorities(ctx, priorities); err != nil {
			return stamped, fmt.Errorf("BackfillQueuePriorities: %w", err)
		}
		stamped += len(ids)
		if len(ids) < backfillBatch {
			return stamped, nil
		}
	}
}

// stillAsks reports whether a pending decision on f still asks a person for
// a verdict: f is open, or it is a threat detection, which only a verdict
// closes.
func stillAsks(f finding.Finding) bool { return !f.Resolved() || f.Type == "threat" }

// scanCursor is where a queue read past the scan cap resumes: the action
// class it was read for and the scan key of the last decision it examined.
// The key is a position in the order, not a snapshot: a decision re-decided
// between two reads (a new priority or decision time) can move across it, and
// is then read again, or not again, by the next page.
type scanCursor struct {
	Class string              `json:"c,omitempty"`
	After reasoncache.ScanKey `json:"a"`
}

func encodeScanCursor(class string, after reasoncache.ScanKey) string {
	b, _ := json.Marshal(scanCursor{Class: class, After: after})
	return base64.RawURLEncoding.EncodeToString(b)
}

// decodeScanCursor is the scan key a cursor resumes after; "" is the start.
// A cursor that is garbled, or was issued for another action class, is
// ErrInvalidQueuePage: resuming it would skip or repeat decisions silently.
func decodeScanCursor(s, class string) (reasoncache.ScanKey, error) {
	if s == "" {
		return reasoncache.ScanKey{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return reasoncache.ScanKey{}, ErrInvalidQueuePage
	}
	var c scanCursor
	if json.Unmarshal(raw, &c) != nil || c.After.FindingID == "" || c.Class != class {
		return reasoncache.ScanKey{}, ErrInvalidQueuePage
	}
	return c.After, nil
}
