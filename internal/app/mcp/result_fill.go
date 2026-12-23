package mcp

import (
	"encoding/json"
	"fmt"
	"strings"
)

// fill refills an over-cap result's top-level lists from empty, one entry at a
// time, always into the list holding the fewest entries (the first such list
// on a tie), while the next entry fits beside the response_truncated notice
// for that state. A list whose next entry does not fit stops; stopped lists
// are retried after any other list grows, since a list that becomes complete
// drops its part of the notice. Each step costs one notice, not one result:
// size counts the bytes encodeFields would write from the kept counts.
type fill struct {
	fields    []field
	lists     []int // indexes of the non-empty lists, in field order
	kept      map[int]int
	overCap   map[int]bool
	base      truncation
	s         resultShape
	hasCursor bool

	fixed  int           // bytes of everything but the lists' entries and the notice
	prefix map[int][]int // prefix[i][k]: bytes of list i's first k entries, separators included
	// units[i][k] is how many distinct unit values list i's first k entries
	// hold, for a list whose limit counts units; nil otherwise.
	units map[int][]int
}

// trailerBytes is `"response_truncated":` and the closing brace.
var trailerBytes = len(`"`+truncatedKey+`":`) + 1

func newFill(fields []field, base truncation, s resultShape) *fill {
	f := &fill{fields: fields, kept: map[int]int{}, overCap: map[int]bool{}, base: base, s: s,
		prefix: map[int][]int{}, units: map[int][]int{}}
	f.fixed = 1 + trailerBytes // '{'
	for i, fl := range fields {
		kb, _ := json.Marshal(fl.key)
		head := len(kb) + 1 + 1 // key, ':' and the trailing ','
		switch {
		case fl.key == "next_cursor":
			f.hasCursor = true
			f.fixed += head + len(fl.raw) // counted out by size when the cursor is dropped
		case fl.full == nil:
			f.fixed += head + len(fl.raw)
		default:
			f.fixed += head + 2 // the brackets
		}
		if len(fl.full) == 0 {
			continue
		}
		f.lists = append(f.lists, i)
		p := make([]int, len(fl.full)+1)
		for k, e := range fl.full {
			p[k+1] = p[k] + len(e)
			if k > 0 {
				p[k+1]++ // the separator
			}
		}
		f.prefix[i] = p
		if s.unit != "" && fl.key == s.pages {
			f.units[i] = unitPrefix(fl.full, s.unit)
		}
	}
	return f
}

// unitPrefix counts, for each prefix of entries, the distinct values of key
// it holds. Each entry is read once.
func unitPrefix(entries []json.RawMessage, key string) []int {
	out := make([]int, len(entries)+1)
	seen := map[string]bool{}
	for k, e := range entries {
		var m map[string]json.RawMessage
		if json.Unmarshal(e, &m) == nil {
			seen[string(m[key])] = true
		}
		out[k+1] = len(seen)
	}
	return out
}

// state is the response_truncated object for the current kept counts. It
// reads the fill and changes nothing.
func (f *fill) state() truncation {
	t := truncation{ResultBytes: f.base.ResultBytes, MaxBytes: f.base.MaxBytes}
	for _, i := range f.lists {
		if n := f.kept[i]; n < len(f.fields[i].full) {
			t.Lists = append(t.Lists, listCut{Field: f.fields[i].key, Kept: n, Total: len(f.fields[i].full), EntryOverCap: f.overCap[i] && n == 0})
			if f.hasCursor && f.fields[i].key == f.s.pages {
				t.NextCursorDropped = true
			}
		}
	}
	t.HowToPage = f.howToPage(t)
	return t
}

// size is the length encodeFields gives the result for the current kept
// counts, counted without writing the lists.
func (f *fill) size() int {
	t := f.state()
	tb, _ := json.Marshal(t)
	n := f.fixed + len(tb)
	for _, i := range f.lists {
		n += f.prefix[i][f.kept[i]]
	}
	if t.NextCursorDropped {
		for _, fl := range f.fields {
			if fl.key == "next_cursor" {
				kb, _ := json.Marshal(fl.key)
				n -= len(kb) + 1 + len(fl.raw) + 1
			}
		}
	}
	return n
}

// encode writes the result for the current kept counts.
func (f *fill) encode() []byte {
	out := make([]field, len(f.fields))
	copy(out, f.fields)
	for _, i := range f.lists {
		out[i].list = out[i].full[:f.kept[i]:f.kept[i]]
	}
	return encodeFields(out, f.state())
}

// run fills the lists, and reports false when even every list empty is over
// the cap.
func (f *fill) run() bool {
	if f.size() > maxResultBytes {
		return false
	}
	// A list whose first entry does not fit with every other list empty is
	// said to hold an entry over the cap while it stays empty. It is still
	// filled like the others: once another list completes and drops its part of
	// the notice, that entry may fit.
	for _, i := range f.lists {
		f.kept[i] = 1
		f.overCap[i] = f.size() > maxResultBytes
		f.kept[i] = 0
	}
	blocked := map[int]bool{}
	for {
		next := -1
		for _, i := range f.lists {
			if blocked[i] || f.kept[i] == len(f.fields[i].full) {
				continue
			}
			if next < 0 || f.kept[i] < f.kept[next] {
				next = i
			}
		}
		if next < 0 {
			break
		}
		f.kept[next]++
		if f.size() > maxResultBytes {
			f.kept[next]--
			blocked[next] = true
			continue
		}
		// The notice changed with this entry (a list that becomes complete drops
		// its part of it), so a stopped list may fit now: retry them all.
		clear(blocked)
	}
	return true
}

// howToPage says, for each shortened list, what to send next to read what it
// left out, naming only arguments the call's form takes.
func (f *fill) howToPage(t truncation) string {
	parts := make([]string, len(t.Lists))
	for i, c := range t.Lists {
		parts[i] = fmt.Sprintf("%s keeps %d of %d entries: %s", c.Field, c.Kept, c.Total, f.readRest(c, t))
	}
	return "the result was over the response cap; " + strings.Join(parts, "; ")
}

// readRest is the advice for one shortened list.
func (f *fill) readRest(c listCut, t truncation) string {
	s := f.s
	if c.EntryOverCap {
		msg := "one entry alone is over the cap"
		if tool, ok := detailTools[c.Field]; ok {
			msg += ", so read entries one at a time with " + tool
		}
		return msg + "; " + narrowing(s)
	}
	limit := c.Kept
	if c.Field == s.pages && s.unit != "" {
		limit = f.unitLimit(c)
	}
	switch {
	case c.Kept == 0:
		return "the other lists' entries left no room; " + narrowing(s)
	case limit == 0:
		// One unit holds every entry: a smaller limit cannot shrink it.
		return narrowing(s)
	}
	switch {
	case c.Field == s.pages && s.args["cursor"] && s.args["limit"]:
		if t.NextCursorDropped {
			return fmt.Sprintf("next_cursor was left out because it would skip the dropped entries; call again with the same cursor and limit=%d, then page on with next_cursor", limit)
		}
		return fmt.Sprintf("call again with limit=%d and page on with next_cursor", limit)
	case (c.Field == "nodes" || c.Field == "edges") && s.args["max_nodes"]:
		return fmt.Sprintf("call again with max_%s=%d, or a narrower query", c.Field, c.Kept)
	case s.args["limit"] && c.Field == s.pages, s.args["limit"] && s.pages == "":
		return fmt.Sprintf("call again with limit=%d, or %s", limit, narrowing(s))
	}
	return narrowing(s)
}

// unitLimit converts a shortened list whose limit counts distinct values of a
// unit into a limit in that unit: the units the kept entries cover, at least 1
// and fewer than the units in the whole list, so the request always shrinks.
// It is 0 when the whole list is one unit, which no limit shrinks.
func (f *fill) unitLimit(c listCut) int {
	for _, i := range f.lists {
		if f.fields[i].key != c.Field || f.units[i] == nil {
			continue
		}
		if total := f.units[i][c.Total]; total > 1 {
			return max(1, min(f.units[i][c.Kept], total-1))
		}
	}
	return 0
}
