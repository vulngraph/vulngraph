package asset

import (
	"encoding/base64"
	"sort"
	"strings"
	"time"
)

// Drift grouping collapses churn: dozens of volumes, autoscaler nodes or
// per-tenant roles first seen in one window read as one row per (kind, asset
// type, provider, account, region, name pattern), so the rare change is not
// buried under the routine ones.

// nameSeparators split a resource name into words.
const nameSeparators = "-_./:@ "

// namePatternWild is the wildcard a pattern puts where names vary.
const namePatternWild = "*"

// minLiteralWords is how many literal words a merged pattern keeps at least:
// fewer and unrelated names ("acme-*-Role") would share a row.
const minLiteralWords = 3

// minVariants is how many distinct values a word position needs across a
// bucket's names before it reads as varying rather than meaningful.
const minVariants = 3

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
func maskWord(w string) string {
	if isDigits(w) || (len(w) >= 6 && isHex(w) && strings.ContainsAny(w, "0123456789")) {
		return namePatternWild
	}
	var b strings.Builder
	for i := 0; i < len(w); {
		j := i
		for j < len(w) && w[j] >= '0' && w[j] <= '9' {
			j++
		}
		switch {
		case j-i >= 2:
			b.WriteString(namePatternWild)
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

// collapseWild joins wildcard words that only separators part ("*-*-*" is
// one "*"), so ip-10-0-12-60 and ip-10-0-7-3 share ip-*.
func collapseWild(parts []string) []string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		n := len(out)
		if p == namePatternWild && n >= 2 && isSeparator(out[n-1]) && out[n-2] == namePatternWild {
			out = out[:n-1]
			continue
		}
		out = append(out, p)
	}
	return out
}

// NamePattern is the pattern a name's generated siblings share: digit and
// hex runs become "*" and adjacent wildcards merge (vol-0c30…54 → vol-*,
// ip-10-0-12-60.us-east-2.compute.internal → ip-*.us-east-*.compute.internal).
// A name with nothing generated in it is its own pattern.
func NamePattern(name string) string {
	parts := splitName(name)
	for i, p := range parts {
		if !isSeparator(p) {
			parts[i] = maskWord(p)
		}
	}
	return strings.Join(collapseWild(parts), "")
}

// wordGlob reports whether one word matches a pattern word, where "*" stands
// for any run of characters (none included).
func wordGlob(pattern, word string) bool {
	p, n := 0, 0
	star, mark := -1, 0
	for n < len(word) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, n
			p++
		case p < len(pattern) && pattern[p] == word[n]:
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
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// PatternCovers reports whether a stored name pattern covers a name, the way
// grouping puts the name in the pattern's row: the name itself, or the name's
// own pattern (NamePattern) with the same words and separators, each word
// equal to the stored one or matched by a stored wildcard word (*corp,
// *). A wildcard word stands for one word, never several, so data-* does not
// cover data-01-old, and a literal word is never covered by a wildcard, so
// prod-db-01 does not cover prod-db-02. It does not depend on what else a
// window holds, so a mute keeps hiding the same names.
func PatternCovers(pattern, name string) bool {
	if pattern == name {
		return true
	}
	base := NamePattern(name)
	if pattern == base {
		return true
	}
	ps, bs := splitName(pattern), splitName(base)
	if len(ps) != len(bs) {
		return false
	}
	for i := range ps {
		switch {
		case ps[i] == bs[i]:
		case isSeparator(ps[i]) || isSeparator(bs[i]):
			return false
		case !strings.Contains(ps[i], namePatternWild) || !wordGlob(ps[i], bs[i]):
			return false
		}
	}
	return true
}

// generatedWord reports a word that carries a generated token: a digit, or
// a run NamePattern masked.
func generatedWord(w string) bool {
	return strings.ContainsAny(w, "0123456789"+namePatternWild)
}

// minFamily is how many distinct values a word position needs before
// dictionary words there (tenant names) read as a generated family rather
// than as names a person chose (prod, stress, load).
const minFamily = 8

// generalisePatterns merges a bucket's patterns that share a shape (the same
// separators, first word and last word) and differ in a word position, so
// per-tenant names such as acme-S3-<tenant>corp-cm-*-ew1-cf-Role become one
// acme-S3-*corp-cm-*-ew1-cf-Role. A position is merged only when its values
// are generated: every value carries a digit or a masked run, or there are
// at least minFamily of them and every pattern already carries a masked run
// (names stamped out by a template). acme-prod-api-Role and
// acme-stress-api-Role stay apart. The varying word keeps its values' common
// prefix and suffix, and the merged pattern keeps every word, so
// PatternCovers matches it word by word. A merge that would leave fewer than
// minLiteralWords literal words is not made. It returns each input pattern's
// merged pattern.
func generalisePatterns(patterns []string) map[string]string {
	type shaped struct {
		pattern string
		parts   []string
	}
	clusters := map[string][]shaped{}
	out := make(map[string]string, len(patterns))
	for _, p := range patterns {
		out[p] = p
		parts := splitName(p)
		if len(parts) < 2*minLiteralWords-1 {
			continue
		}
		var key strings.Builder
		key.WriteString(parts[0] + "\x00" + parts[len(parts)-1] + "\x00")
		for _, part := range parts {
			if isSeparator(part) {
				key.WriteString(part)
			} else {
				key.WriteByte('w')
			}
		}
		clusters[key.String()] = append(clusters[key.String()], shaped{p, parts})
	}
	for _, members := range clusters {
		if len(members) < minVariants {
			continue
		}
		templated := true
		for _, m := range members {
			templated = templated && strings.Contains(m.pattern, namePatternWild)
		}
		width := len(members[0].parts)
		wild := make([]string, width)
		for i := 1; i < width-1; i++ {
			if isSeparator(members[0].parts[i]) {
				continue
			}
			values := map[string]bool{}
			generated := true
			for _, m := range members {
				values[m.parts[i]] = true
				generated = generated && generatedWord(m.parts[i])
			}
			if len(values) >= minVariants && (generated || (templated && len(values) >= minFamily)) {
				wild[i] = affixWild(values)
			}
		}
		for _, m := range members {
			merged := make([]string, width)
			literal, changed := 0, false
			for i, part := range m.parts {
				if wild[i] != "" {
					part, changed = wild[i], true
				}
				merged[i] = part
				if !isSeparator(part) && !strings.Contains(part, namePatternWild) {
					literal++
				}
			}
			if changed && literal >= minLiteralWords {
				out[m.pattern] = strings.Join(merged, "")
			}
		}
	}
	return out
}

// affixWild is "*" with the prefix and suffix every value shares
// (yellowcorp, creamcorp, silvercorp → *corp).
func affixWild(values map[string]bool) string {
	var vs []string
	for v := range values {
		vs = append(vs, v)
	}
	sort.Strings(vs)
	prefix, suffix := vs[0], vs[0]
	for _, v := range vs[1:] {
		for !strings.HasPrefix(v, prefix) {
			prefix = prefix[:len(prefix)-1]
		}
		for !strings.HasSuffix(v, suffix) {
			suffix = suffix[1:]
		}
	}
	shortest := len(vs[0])
	for _, v := range vs {
		shortest = min(shortest, len(v))
	}
	if len(prefix)+len(suffix) > shortest {
		suffix = suffix[len(prefix)+len(suffix)-shortest:]
	}
	// One shared letter is chance (stress, tenants), not a family name.
	if len(prefix) < 2 {
		prefix = ""
	}
	if len(suffix) < 2 {
		suffix = ""
	}
	return strings.ReplaceAll(prefix, namePatternWild, "") + namePatternWild + strings.ReplaceAll(suffix, namePatternWild, "")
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
	// Pattern names the members: the shared name pattern, or a group of
	// one's own name. MutePattern is what a mute of the group stores: the
	// same, so it covers the row's names (PatternCovers) and, for a group of
	// one, that name alone.
	Pattern         string
	MutePattern     string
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
		idx := byBucket[b]
		base := make([]string, len(idx))
		var distinct []string
		seen := map[string]bool{}
		for j, i := range idx {
			base[j] = NamePattern(driftDisplayName(events[i]))
			if !seen[base[j]] {
				seen[base[j]] = true
				distinct = append(distinct, base[j])
			}
		}
		merged := generalisePatterns(distinct)
		at := map[string]int{}
		start := len(groups)
		for j, i := range idx {
			pattern := merged[base[j]]
			g, ok := at[pattern]
			if !ok {
				g = len(groups)
				at[pattern] = g
				groups = append(groups, DriftGroup{
					Kind: b.kind, AssetType: b.assetType,
					Provider: b.provider, AccountID: b.account, Region: b.region, Pattern: pattern, MutePattern: pattern,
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
				groups[g].MutePattern = groups[g].Pattern
			}
			groups[g].Key = EncodeDriftGroupKey(b, groups[g].Pattern)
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
