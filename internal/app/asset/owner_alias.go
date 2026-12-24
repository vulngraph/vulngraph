package asset

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Bounds of the operator's owner configuration (owner tag keys and alias
// groups), checked by ValidateOwnerConfig.
const (
	MaxOwnerTagKeys     = 50
	MaxOwnerAliasGroups = 200
	MaxAliasesPerGroup  = 50
	maxOwnerLabelLen    = 200
)

// ownerLikeKeyPattern matches a tag key whose name reads as an owner: one of
// the owner words as a whole token ("owned_by", "cost-reporter-team",
// "Squad"). RE2 syntax, so ClickHouse match() and Go agree on it.
const ownerLikeKeyPattern = `(?i)(^|[^a-z])(owner|owners|owned|ownedby|ownership|team|teams|squad|maintainer|maintainers|steward)([^a-z]|$)`

var ownerLikeKeyRE = regexp.MustCompile(ownerLikeKeyPattern)

// OwnerLikeTagKey reports whether a tag key's name reads as an owner.
func OwnerLikeTagKey(key string) bool { return ownerLikeKeyRE.MatchString(key) }

// ErrInvalidOwnerConfig is an owner configuration ValidateOwnerConfig refuses.
var ErrInvalidOwnerConfig = errors.New("asset: invalid owner configuration")

// OwnerAliasGroup names one team by its canonical name and the other labels
// it is known by ("product-security" = "prodsec", "security").
type OwnerAliasGroup struct {
	Canonical string
	Aliases   []string
}

// OwnerConfig is the operator's owner configuration beyond OWNER_TAG_KEYS:
// extra owner tag keys and the alias groups. The zero value configures
// nothing: the given keys are used as they are and no owner is renamed.
type OwnerConfig struct {
	TagKeys []string
	Aliases OwnerAliases
}

// Keys is the tag key list resolution consults: base (nil means
// DefaultOwnerTagKeys), then the stored keys. Stored keys come after the
// defaults, so adding one never changes the owner of an asset already owned
// through a default key.
func (c OwnerConfig) Keys(base []string) []string {
	if base == nil {
		base = DefaultOwnerTagKeys
	}
	out := make([]string, 0, len(base)+len(c.TagKeys))
	seen := map[string]bool{}
	for _, k := range append(slices.Clone(base), c.TagKeys...) {
		k = strings.TrimSpace(k)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// OwnerFoldKey is the form two owner labels are compared in when matching an
// alias or a filter: NormalizeOwner, then an email address reduced to its local
// part, so "Jane.Doe@example.com", "jane.doe@corp.example" and "jane.doe" are
// the same person. It is used only for matching; stored owners keep their
// NormalizeOwner form. ownerFoldSQL is the same fold in ClickHouse.
func OwnerFoldKey(team string) string {
	local, _, _ := strings.Cut(NormalizeOwner(team), "@")
	return local
}

// ownerFoldSQL is OwnerFoldKey over an already-normalised owner expression.
func ownerFoldSQL(expr string) string {
	return "splitByChar('@', " + expr + ")[1]"
}

// OwnerAliases resolves any label of an alias group to the group: Canonical
// renames it, MatchKeys lists every label a filter on it must accept.
type OwnerAliases struct {
	canonical map[string]string   // fold key → canonical (NormalizeOwner form)
	members   map[string][]string // canonical → fold keys of the group, sorted
}

// NewOwnerAliases indexes validated groups (ValidateOwnerConfig).
func NewOwnerAliases(groups []OwnerAliasGroup) OwnerAliases {
	a := OwnerAliases{canonical: map[string]string{}, members: map[string][]string{}}
	for _, g := range groups {
		canon := NormalizeOwner(g.Canonical)
		for _, label := range append([]string{g.Canonical}, g.Aliases...) {
			k := OwnerFoldKey(label)
			if k == "" {
				continue
			}
			a.canonical[k] = canon
			if !slices.Contains(a.members[canon], k) {
				a.members[canon] = append(a.members[canon], k)
			}
		}
		slices.Sort(a.members[canon])
	}
	return a
}

// Canonical is the group name of team when team is one of a group's labels,
// otherwise team unchanged ("" stays "").
func (a OwnerAliases) Canonical(team string) string {
	if team == "" {
		return team
	}
	if c, ok := a.canonical[OwnerFoldKey(team)]; ok {
		return c
	}
	return team
}

// MatchKeys are the fold keys an owner filter on team accepts: every label
// of team's alias group, or team's own fold key when it is in none. Empty
// for a blank team.
func (a OwnerAliases) MatchKeys(team string) []string {
	k := OwnerFoldKey(team)
	if k == "" {
		return nil
	}
	if c, ok := a.canonical[k]; ok {
		return slices.Clone(a.members[c])
	}
	return []string{k}
}

// OwnerMatches reports whether a resolved owner satisfies a filter's MatchKeys.
func OwnerMatches(team string, matchKeys []string) bool {
	k := OwnerFoldKey(team)
	return k != "" && slices.Contains(matchKeys, k)
}

// ValidateOwnerConfig checks stored owner tag keys and alias groups: bounded
// sizes, no blank or oversized label, and no label (by OwnerFoldKey) in two
// groups — a label that names two teams names neither.
func ValidateOwnerConfig(tagKeys []string, groups []OwnerAliasGroup) error {
	if len(tagKeys) > MaxOwnerTagKeys {
		return fmt.Errorf("%w: at most %d owner tag keys", ErrInvalidOwnerConfig, MaxOwnerTagKeys)
	}
	seenKey := map[string]bool{}
	for _, k := range tagKeys {
		switch {
		case strings.TrimSpace(k) != k || k == "":
			return fmt.Errorf("%w: owner tag key %q is blank or has surrounding spaces", ErrInvalidOwnerConfig, k)
		case len(k) > maxOwnerLabelLen:
			return fmt.Errorf("%w: owner tag key longer than %d characters", ErrInvalidOwnerConfig, maxOwnerLabelLen)
		case seenKey[k]:
			return fmt.Errorf("%w: owner tag key %q is listed twice", ErrInvalidOwnerConfig, k)
		}
		seenKey[k] = true
	}
	if len(groups) > MaxOwnerAliasGroups {
		return fmt.Errorf("%w: at most %d alias groups", ErrInvalidOwnerConfig, MaxOwnerAliasGroups)
	}
	owner := map[string]string{} // fold key → canonical of the group holding it
	for _, g := range groups {
		if len(g.Aliases) == 0 {
			return fmt.Errorf("%w: alias group %q has no aliases", ErrInvalidOwnerConfig, g.Canonical)
		}
		if len(g.Aliases) > MaxAliasesPerGroup {
			return fmt.Errorf("%w: alias group %q has more than %d aliases", ErrInvalidOwnerConfig, g.Canonical, MaxAliasesPerGroup)
		}
		for _, label := range append([]string{g.Canonical}, g.Aliases...) {
			k := OwnerFoldKey(label)
			switch {
			case k == "":
				return fmt.Errorf("%w: alias group %q has a blank label", ErrInvalidOwnerConfig, g.Canonical)
			case len(label) > maxOwnerLabelLen:
				return fmt.Errorf("%w: owner label longer than %d characters", ErrInvalidOwnerConfig, maxOwnerLabelLen)
			}
			if prev, ok := owner[k]; ok {
				if prev == g.Canonical {
					return fmt.Errorf("%w: %q is listed twice in alias group %q", ErrInvalidOwnerConfig, label, g.Canonical)
				}
				return fmt.Errorf("%w: %q is in alias groups %q and %q", ErrInvalidOwnerConfig, label, prev, g.Canonical)
			}
			owner[k] = g.Canonical
		}
	}
	return nil
}
