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
	"github.com/vulngraph/vulngraph/pkg/log"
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
// were examined.
func (s *Service) scanPending(ctx context.Context, actionClass string, after reasoncache.ScanKey) (pendingScan, error) {
	out := pendingScan{byID: map[string]finding.Finding{}}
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
		keep, err := s.stillPending(ctx, batch, out.byID)
		if err != nil {
			return pendingScan{}, fmt.Errorf("scanPending: %w", err)
		}
		for i, e := range batch {
			if len(out.entries) == pendingScanLimit {
				out.cut, out.next = true, batch[i-1].ScanKey()
				return out, nil
			}
			out.read++
			if keep[e.FindingID] {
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
// A decision whose queue priority was never recorded gets it stamped from its
// finding, so the next scan ranks it where it belongs (best-effort).
func (s *Service) stillPending(ctx context.Context, batch []reasoncache.Entry, byID map[string]finding.Finding) (map[string]bool, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	ids := make([]string, len(batch))
	for i, e := range batch {
		ids[i] = e.FindingID
	}
	var (
		resolved map[string]string
		findings []finding.Finding
	)
	err := concurrent.Reads(ctx,
		func(ctx context.Context) (err error) {
			resolved, err = s.verdicts.ResolvedFingerprints(ctx, ids)
			return err
		},
		func(ctx context.Context) (err error) {
			findings, err = s.findings.ByIDs(ctx, ids)
			return err
		})
	if err != nil {
		return nil, fmt.Errorf("stillPending: %w", err)
	}
	found := make(map[string]finding.Finding, len(findings))
	for _, f := range findings {
		found[f.ID] = f
	}
	keep := make(map[string]bool, len(batch))
	priorities := map[string]int{}
	for _, e := range batch {
		f, ok := found[e.FindingID]
		if ok && !e.QueuePriorityKnown {
			priorities[e.FindingID] = respond.QueuePriority(f)
		}
		if fp, ok := resolved[e.FindingID]; ok && boundTo(fp, e) {
			continue
		}
		if !ok || !stillAsks(f) {
			continue
		}
		keep[e.FindingID] = true
		byID[f.ID] = f
	}
	if err := s.pending.SetQueuePriorities(ctx, priorities); err != nil {
		log.FromContext(ctx).Warn().Err(err).Int("decisions", len(priorities)).
			Msg("govern: queue priorities not recorded; those decisions keep reading first")
	}
	return keep, nil
}

// stillAsks reports whether a pending decision on f still asks a person for
// a verdict: f is open, or it is a threat detection, which only a verdict
// closes.
func stillAsks(f finding.Finding) bool { return !f.Resolved() || f.Type == "threat" }

// scanCursor is where a queue read past the scan cap resumes: the action
// class it was read for and the scan key of the last decision it examined.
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
