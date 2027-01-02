package govern

import (
	"context"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// QueueSummary is what the open queue asks of a person, as two counts:
// Proposals is the queued clusters (one proposed action per check and action
// class), Verdicts the decisions they need once pattern groups count as one.
// Verdicts <= Proposals always.
type QueueSummary struct {
	Proposals int
	Verdicts  int
}

// QueueSummaryResult carries the same scan bounds as Queue.
type QueueSummaryResult struct {
	QueueSummary
	Truncated                     bool
	DecisionsTotal, DecisionsRead int
}

// QueueSummary reads the live queue without building cards or teaching values.
func (s *Service) QueueSummary(ctx context.Context) (QueueSummaryResult, error) {
	lookup := s.findings.ByIDs
	if narrow, ok := s.findings.(interface {
		QueueSummaryByIDs(context.Context, []string) ([]finding.Finding, error)
	}); ok {
		lookup = narrow.QueueSummaryByIDs
	}
	q, scan, pol, err := s.loadQueue(ctx, "", reasoncache.ScanKey{}, lookup)
	if err != nil {
		return QueueSummaryResult{}, fmt.Errorf("QueueSummary: %w", err)
	}
	groups := make(map[string]*QueueItem)
	var items []QueueItem
	for _, e := range scan.entries {
		f := scan.byID[e.FindingID]
		key := f.CheckID + "|" + e.ActionClass
		g := groups[key]
		if g == nil {
			title := f.Title
			if title == "" && !e.Stale() {
				title = e.Summary
			}
			g = &QueueItem{Title: title, CheckID: f.CheckID, ActionClass: e.ActionClass, SafetyBand: e.SafetyBand, ConfidenceScore: e.ConfidenceScore, Outcome: e.Outcome}
			groups[key] = g
		}
		g.SafetyBand = respond.WorstSafetyBand(g.SafetyBand, e.SafetyBand)
		g.Urgent = g.Urgent || respond.UrgentEvidence(f) != ""
		if e.ConfidenceScore < g.ConfidenceScore {
			g.ConfidenceScore = e.ConfidenceScore
		}
	}
	for _, item := range groups {
		items = append(items, *item)
	}
	items = applyPolicyRules(pol, items)
	return QueueSummaryResult{QueueSummary: SummarizeQueue(items), Truncated: q.Truncated(), DecisionsTotal: q.DecisionsTotal, DecisionsRead: q.DecisionsRead}, nil
}

// SummarizeQueue counts the verdicts the queue needs, grouped exactly as the
// Decisions page groups it (frontend/src/components/queue.tsx tierQueue and
// groupQueue): items split by safety tier, then within a tier an exact pattern
// (same check, or title when there is no check, and action class) of two or
// more is one verdict, then among the rest a title family (the title before
// its first colon, and action class) of three or more is one verdict, and
// every other item is a verdict of its own. The two must agree: Home shows
// this count and links to that page.
func SummarizeQueue(items []QueueItem) QueueSummary {
	byTier := map[string][]QueueItem{}
	for _, it := range items {
		t := safetyTier(it.SafetyBand)
		byTier[t] = append(byTier[t], it)
	}
	verdicts := 0
	for _, tier := range byTier {
		verdicts += tierVerdicts(tier)
	}
	return QueueSummary{Proposals: len(items), Verdicts: verdicts}
}

func safetyTier(band string) string {
	switch band {
	case "safe", "caution", "risky":
		return band
	}
	return "unknown"
}

func tierVerdicts(items []QueueItem) int {
	byPattern := map[string]int{}
	for _, it := range items {
		byPattern[patternKey(it)]++
	}
	verdicts := 0
	byFamily := map[string]int{}
	for _, it := range items {
		if byPattern[patternKey(it)] >= 2 {
			continue
		}
		byFamily[titleFamily(it.Title)+"::"+it.ActionClass]++
	}
	for _, n := range byPattern {
		if n >= 2 {
			verdicts++
		}
	}
	for _, n := range byFamily {
		if n >= 3 {
			verdicts++
		} else {
			verdicts += n
		}
	}
	return verdicts
}

func patternKey(it QueueItem) string {
	check := it.CheckID
	if check == "" {
		check = it.Title
	}
	return check + "::" + it.ActionClass
}

// titleFamily is the title before its first colon, trimmed, or the whole
// title when the colon is absent or leads it.
func titleFamily(title string) string {
	if i := strings.Index(title, ":"); i > 0 {
		return strings.TrimSpace(title[:i])
	}
	return title
}
