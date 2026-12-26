package overview

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/vulngraph/vulngraph/internal/app/suppress"
)

const (
	// maxNameBytes truncates any name that came from the estate.
	maxNameBytes = 20
	// maxKindBytes truncates the kind and type words of a listed change.
	maxKindBytes = 16
	// maxIDBytes truncates a listed change's asset id. The line names the
	// changed field; its old and new values are left to the JSON.
	maxIDBytes = 24
	// maxListed caps every comma-separated list.
	maxListed = 4
)

var (
	severityOrder = []string{"critical", "high", "medium", "low", "info"}
	kindOrder     = []string{"new_exposure", "removed_exposure", "changed", "new_asset"}
)

// Text renders the overview as compact plain lines for a model prompt. The
// output depends only on the overview. A section that is not known renders as
// "not measured", never as numbers. Names come from the estate and can be
// chosen by an attacker, so they are stripped of control characters and
// truncated; the caller must still fence the whole block.
func (o Overview) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "as of %s\n", stamp(o.GeneratedAt))
	b.WriteString(o.Findings.line() + "\n")
	b.WriteString(o.Graph.line() + "\n")
	b.WriteString(o.Connectors.line() + "\n")
	b.WriteString(o.Changes.line())
	b.WriteString(o.Suppressions.line() + "\n")
	return b.String()
}

func (f FindingsSection) line() string {
	if !f.Known {
		return "findings: not measured"
	}
	parts := []string{fmt.Sprintf("findings: %d open", f.Open)}
	if f.RuntimeAlerts > 0 {
		parts = append(parts, fmt.Sprintf("%d runtime alerts (not counted as findings)", f.RuntimeAlerts))
	}
	if s := counts(f.BySeverity, severityOrder); s != "" {
		parts = append(parts, "severity "+s)
	}
	if s := counts(f.ByBand, nil); s != "" {
		parts = append(parts, "score band "+s)
	}
	if s := nameCounts(f.TopOwners); s != "" {
		parts = append(parts, "top owners "+s)
	}
	if s := nameCounts(f.TopEnvironments); s != "" {
		parts = append(parts, "environments "+s)
	}
	return strings.Join(parts, "; ")
}

func (g GraphSection) line() string {
	if !g.Known {
		return "graph: not measured"
	}
	built := "never built"
	if g.LastBuiltAt != nil {
		built = "built " + stamp(*g.LastBuiltAt)
	}
	if !g.Ready {
		return "graph: not ready (" + built + "); node counts are not meaningful"
	}
	return fmt.Sprintf("graph: ready; %d assets, %d roles, %d repos; %s", g.Assets, g.Roles, g.Repos, built)
}

func (c ConnectorsSection) line() string {
	if !c.Known {
		return "connectors: not measured"
	}
	parts := []string{fmt.Sprintf("connectors: %d (%d enabled: %d synced ok, %d partial, %d stale, %d pending, %d error)",
		c.Total, c.Enabled, c.SyncOK, c.Partial, c.Stale, c.Pending, c.Errored)}
	if c.Interrupted > 0 {
		parts = append(parts, fmt.Sprintf("%d interrupted by a worker restart, retried by the next sweep", c.Interrupted))
	}
	if s := counts(c.ByType, nil); s != "" {
		parts = append(parts, "by type "+s)
	}
	if c.OldestSuccessAt != nil {
		parts = append(parts, "oldest successful sync "+stamp(*c.OldestSuccessAt))
	}
	if c.NeverSucceeded > 0 {
		parts = append(parts, fmt.Sprintf("%d enabled never synced", c.NeverSucceeded))
	}
	return strings.Join(parts, "; ")
}

// line ends with a newline: the events are listed on following lines.
func (c ChangesSection) line() string {
	if !c.Known {
		return "changes (24h): not measured\n"
	}
	total := 0
	for _, n := range c.ByKind {
		total += n
	}
	if total == 0 {
		if c.CountsAtLeast {
			return "changes (24h): incomplete read, none listed\n"
		}
		return "changes (24h): none\n"
	}
	head := "changes (24h)"
	if c.CountsAtLeast {
		head = "changes (24h, counts are lower bounds)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", head, counts(c.ByKind, kindOrder))
	events := c.Events
	if len(events) > MaxChangeEvents {
		events = events[:MaxChangeEvents]
	}
	for _, e := range events {
		field := ""
		if e.Field != "" {
			field = " " + clipTo(e.Field, maxKindBytes)
		}
		if e.FirstRecorded {
			field += " first recorded, not a rename"
		}
		fmt.Fprintf(&b, "- %s %s (%s, id %s)%s %s\n", clipTo(e.Kind, maxKindBytes), clip(e.Asset),
			clipTo(e.AssetType, maxKindBytes), clipTail(e.AssetID, maxIDBytes), field, stamp(e.DetectedAt))
	}
	return b.String()
}

func (s SuppressionsSection) line() string {
	if !s.Known {
		return "suppressions: not measured"
	}
	return fmt.Sprintf("suppressions: %d active, %d expire within %d days, %d expired",
		s.Active, s.ExpiringSoon, int(suppress.ExpiryNoticeWindow/(24*time.Hour)), s.Expired)
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// counts renders "name n, name n": the preferred names first in that order,
// then the rest by count, at most maxListed in all.
func counts(m map[string]int, preferred []string) string {
	var names []string
	seen := map[string]bool{}
	for _, k := range preferred {
		if _, ok := m[k]; ok {
			names = append(names, k)
			seen[k] = true
		}
	}
	var rest []string
	for k := range m {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Slice(rest, func(i, j int) bool {
		if m[rest[i]] != m[rest[j]] {
			return m[rest[i]] > m[rest[j]]
		}
		return rest[i] < rest[j]
	})
	names = append(names, rest...)
	if len(names) > maxListed {
		names = names[:maxListed]
	}
	parts := make([]string, len(names))
	for i, k := range names {
		parts[i] = fmt.Sprintf("%s %d", clip(k), m[k])
	}
	return strings.Join(parts, ", ")
}

func nameCounts(list []NameCount) string {
	if len(list) > maxListed {
		list = list[:maxListed]
	}
	parts := make([]string, len(list))
	for i, nc := range list {
		parts[i] = fmt.Sprintf("%s %d", clip(nc.Name), nc.Count)
	}
	return strings.Join(parts, ", ")
}

// clip makes an estate-supplied name safe for one line: control characters
// become spaces and the result is cut to maxNameBytes (or the given limit) on
// a rune boundary.
func clip(s string) string { return clipTo(s, maxNameBytes) }

// clipTail is clip for an id or a changed value, cut to limit from the front:
// the end of an ARN or an image reference (the resource name, the tag, the
// digest's last characters) is what tells two apart.
func clipTail(s string, limit int) string {
	s = clipTo(s, len(s))
	if len(s) <= limit {
		return s
	}
	cut := len(s) - limit
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	return "..." + s[cut:]
}

func clipTo(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
