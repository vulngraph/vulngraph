package skill

import (
	"slices"
	"strings"
)

// General reports whether the skill names nothing it applies to, so it
// applies to any investigation.
func (a AppliesTo) General() bool {
	return len(a.CheckIDs) == 0 && len(a.AssetTypes) == 0 && len(a.Relations) == 0
}

// Matches reports whether the skill applies to an investigation: a general
// skill always does, any other when one list has a match. Check ids compare
// case-insensitively; an entry ending in * is a prefix.
func (a AppliesTo) Matches(c MatchContext) bool {
	if a.General() {
		return true
	}
	for _, want := range a.CheckIDs {
		for _, got := range c.CheckIDs {
			if prefix, ok := strings.CutSuffix(want, "*"); ok {
				if len(got) >= len(prefix) && strings.EqualFold(got[:len(prefix)], prefix) {
					return true
				}
			} else if strings.EqualFold(want, got) {
				return true
			}
		}
	}
	return (c.AssetType != "" && slices.Contains(a.AssetTypes, c.AssetType)) ||
		slices.ContainsFunc(c.Relations, func(r string) bool { return slices.Contains(a.Relations, r) })
}

// Hints returns the names of at most MaxHints entries that apply to c,
// required skills first, then specific before general, then by name.
func Hints(entries []Entry, c MatchContext) []string {
	var hit []Entry
	for _, e := range entries {
		if e.Enabled && e.Problem == "" && e.AppliesTo.Matches(c) {
			hit = append(hit, e)
		}
	}
	slices.SortFunc(hit, func(a, b Entry) int {
		switch {
		case a.Required != b.Required:
			if a.Required {
				return -1
			}
			return 1
		case a.AppliesTo.General() != b.AppliesTo.General():
			if b.AppliesTo.General() {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	hit = hit[:min(len(hit), MaxHints)]
	names := make([]string, len(hit))
	for i, e := range hit {
		names[i] = e.Name
	}
	return names
}
