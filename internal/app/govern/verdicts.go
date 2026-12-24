package govern

import "strings"

// QueueSummary is what the open queue asks of a person, as two counts:
// Proposals is the queued clusters (one proposed action per check and action
// class), Verdicts the decisions they need once pattern groups count as one.
// Verdicts <= Proposals always.
type QueueSummary struct {
	Proposals int
	Verdicts  int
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
