package asset

import (
	"encoding/base64"
	"sort"
	"strings"
	"time"
)

// Drift grouping collapses churn: dozens of volumes, autoscaler nodes or
// stamped-out roles first seen in one window read as one row per (kind,
// asset type, provider, account, region, name mask), so the rare change is
// not buried under the routine ones. Only generated characters (digit runs,
// hex ids) are masked; names that differ in letters never share a row.

// nameSeparators split a resource name into words.
const nameSeparators = "-_./:@ "

// NameMaskToken stands for one run of generated characters in a name mask.
// It is not a glob: a mask matches a name only when the name's own mask
// (NameMask) is the same string, so web# covers web03 and never webadmin.
const NameMaskToken = "#"

// splitName cuts a name into words and single-character separators, in order.
func splitName(name string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(name); i++ {
		if strings.IndexByte(nameSeparators, name[i]) < 0 {
			continue
		}
		if i > start {
			parts = append(parts, name[start:i])
		}
		parts = append(parts, name[i:i+1])
		start = i + 1
	}
	if start < len(name) {
		parts = append(parts, name[start:])
	}
	return parts
}

func isSeparator(part string) bool {
	return len(part) == 1 && strings.IndexByte(nameSeparators, part[0]) >= 0
}

// maskWord replaces the parts of a word that read as generated: a word of
// digits, a hex run of six or more with a digit in it (a resource id), or a
// run of two or more digits inside a word (web01). A single digit inside a
// word (s3, k8s, ew1) is kept: it is part of the name, not a counter.
// Letters are never masked.
func maskWord(w string) string {
	if isDigits(w) || (len(w) >= 6 && isHex(w) && strings.ContainsAny(w, "0123456789")) {
		return NameMaskToken
	}
	var b strings.Builder
	for i := 0; i < len(w); {
		j := i
		for j < len(w) && w[j] >= '0' && w[j] <= '9' {
			j++
		}
		switch {
		case j-i >= 2:
			b.WriteString(NameMaskToken)
			i = j
		case j > i:
			b.WriteString(w[i:j])
			i = j
		default:
			b.WriteByte(w[i])
			i++
		}
	}
	return b.String()
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return s != ""
}

// collapseMasks joins masked words that only separators part ("#-#-#" is
// one "#"), so ip-10-11-12-60 and ip-10-0-7-3 share ip-#.
func collapseMasks(parts []string) []string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		n := len(out)
		if p == NameMaskToken && n >= 2 && isSeparator(out[n-1]) && out[n-2] == NameMaskToken {
			out = out[:n-1]
			continue
		}
		out = append(out, p)
	}
	return out
}

// NameMask is the mask a name's generated siblings share: digit and hex runs
// become # and adjacent masked words merge (vol-0c30…54 → vol-#,
// ip-10-0-12-60.us-east-2.compute.internal → ip-#.us-east-#.compute.internal).
// A name with nothing generated in it is its own mask. A row groups the names
// with one mask, and a row's mute matches exactly those names.
func NameMask(name string) string {
	parts := splitName(name)
	for i, p := range parts {
		if !isSeparator(p) {
			parts[i] = maskWord(p)
		}
	}
	return strings.Join(collapseMasks(parts), "")
}

// GlobMatches reports whether name matches an admin-typed glob, where "*"
// stands for any run of characters (none included) and every other character
// for itself. Only a person's own name_glob is matched this way; a row's mask
// never is.
func GlobMatches(glob, name string) bool {
	p, n := 0, 0
	star, mark := -1, 0
	for n < len(name) {
		switch {
		case p < len(glob) && glob[p] == '*':
			star, mark = p, n
			p++
		case p < len(glob) && glob[p] == name[n]:
			p++
			n++
		case star >= 0:
			p = star + 1
			mark++
			n = mark
		default:
			return false
		}
	}
	for p < len(glob) && glob[p] == '*' {
		p++
	}
	return p == len(glob)
}

// DriftGroup is one row of the grouped drift view: the changes of one kind
// to assets of one type in one place whose names share a pattern.
// FindingsUnknown and ScoreUnknown count the members whose findings or score
// were not read: FindingsCount and MaxScore then cover only the others, so
// they are lower bounds.
type DriftGroup struct {
	Key       string
	Kind      DriftKind
	AssetType string
	Provider  string
	AccountID string
	Region    string
	// Pattern names the members: their shared name mask, or a group of
	// one's own name. A mute of the group stores MuteMask (the mask, matched
	// by equality with each name's NameMask) or, for a group of one,
	// MuteName (that name, matched exactly): never a glob.
	Pattern         string
	MuteMask        string
	MuteName        string
	Count           int
	FindingsCount   int
	FindingsUnknown int
	MaxScore        int
	ScoreUnknown    int
	Hidden          int
	FirstDetected   time.Time
	LastDetected    time.Time
	// Sample is the newest member: the row a group of one shows.
	Sample DriftEvent
}

// driftBucket is what a group's members share besides their name pattern.
type driftBucket struct {
	kind                                 DriftKind
	assetType, provider, account, region string
}

func bucketOf(e DriftEvent) driftBucket {
	return driftBucket{e.Kind, e.AssetType, e.Provider, e.AccountID, e.Region}
}

// driftDisplayName is the name an event is grouped and matched by: its name,
// or its id when it has none.
func driftDisplayName(e DriftEvent) string {
	if e.AssetName != "" {
		return e.AssetName
	}
	return e.AssetID
}

// EncodeDriftGroupKey is the opaque key of a group.
func EncodeDriftGroupKey(b driftBucket, pattern string) string {
	raw := strings.Join([]string{string(b.kind), b.assetType, b.provider, b.account, b.region, pattern}, "\x00")
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// parseDriftGroupKey reads a key EncodeDriftGroupKey made; ok is false for
// anything else.
func parseDriftGroupKey(key string) (driftBucket, string, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(key)
	if err != nil {
		return driftBucket{}, "", false
	}
	f := strings.Split(string(raw), "\x00")
	if len(f) != 6 {
		return driftBucket{}, "", false
	}
	kind, ok := ParseDriftKind(f[0])
	if !ok {
		return driftBucket{}, "", false
	}
	return driftBucket{kind, f[1], f[2], f[3], f[4]}, f[5], true
}

// driftKindRank orders kinds by how much a person needs to see them: a new
// exposure first, a first sighting last.
var driftKindRank = map[DriftKind]int{
	DriftKindNewExposure:     0,
	DriftKindChanged:         1,
	DriftKindRemovedExposure: 2,
	DriftKindNewAsset:        3,
}

// groupDrift groups events (newest first) into rows, ordered by kind rank,
// then worst score, findings and size. hidden marks the events a mute hides.
// members maps each group's key to its events' indices: a group's members are
// exactly the events counted in its row.
func groupDrift(events []DriftEvent, hidden []bool) (groups []DriftGroup, members map[string][]int) {
	byBucket := map[driftBucket][]int{}
	var order []driftBucket
	for i, e := range events {
		b := bucketOf(e)
		if _, ok := byBucket[b]; !ok {
			order = append(order, b)
		}
		byBucket[b] = append(byBucket[b], i)
	}
	var memberIdx [][]int
	for _, b := range order {
		at := map[string]int{}
		start := len(groups)
		for _, i := range byBucket[b] {
			mask := NameMask(driftDisplayName(events[i]))
			g, ok := at[mask]
			if !ok {
				g = len(groups)
				at[mask] = g
				groups = append(groups, DriftGroup{
					Key: EncodeDriftGroupKey(b, mask), Kind: b.kind, AssetType: b.assetType,
					Provider: b.provider, AccountID: b.account, Region: b.region, Pattern: mask, MuteMask: mask,
					Sample: events[i], LastDetected: events[i].DetectedAt, FirstDetected: events[i].DetectedAt,
				})
				memberIdx = append(memberIdx, nil)
			}
			addToGroup(&groups[g], events[i], hidden != nil && hidden[i])
			memberIdx[g] = append(memberIdx[g], i)
		}
		// A group of one names its member, and hiding it hides that name
		// alone, never its siblings.
		for g := start; g < len(groups); g++ {
			if groups[g].Count == 1 {
				groups[g].Pattern = driftDisplayName(groups[g].Sample)
				groups[g].MuteMask, groups[g].MuteName = "", groups[g].Pattern
			}
		}
	}
	members = make(map[string][]int, len(groups))
	for g := range groups {
		members[groups[g].Key] = memberIdx[g]
	}
	sort.SliceStable(groups, func(i, j int) bool {
		a, b := groups[i], groups[j]
		switch {
		case driftKindRank[a.Kind] != driftKindRank[b.Kind]:
			return driftKindRank[a.Kind] < driftKindRank[b.Kind]
		case a.MaxScore != b.MaxScore:
			return a.MaxScore > b.MaxScore
		case a.FindingsCount != b.FindingsCount:
			return a.FindingsCount > b.FindingsCount
		case a.Count != b.Count:
			return a.Count > b.Count
		}
		return a.Key < b.Key
	})
	return groups, members
}

func addToGroup(g *DriftGroup, e DriftEvent, hidden bool) {
	g.Count++
	if hidden {
		g.Hidden++
	}
	if e.FindingsKnown {
		g.FindingsCount += e.FindingsCount
	} else {
		g.FindingsUnknown++
	}
	if e.ScoreKnown {
		g.MaxScore = max(g.MaxScore, e.MaxScore)
	} else {
		g.ScoreUnknown++
	}
	if e.DetectedAt.After(g.LastDetected) {
		g.LastDetected, g.Sample = e.DetectedAt, e
	}
	if e.DetectedAt.Before(g.FirstDetected) {
		g.FirstDetected = e.DetectedAt
	}
}
