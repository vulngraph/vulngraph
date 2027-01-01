package mcp

import (
	"encoding/json"
	"strconv"
)

// fill refills an over-cap result's top-level lists from empty, one entry at a
// time, always into the list holding the fewest entries (the first such list
// on a tie), while the result with its response_truncated notice still fits.
// A list whose next entry does not fit stops; stopped lists are retried after
// any list grows, since a list that becomes complete drops its part of the
// notice. Each step costs one notice, not one result: size counts the bytes
// encodeFields would write from the kept counts. The count assumes input
// produced by encoding/json (no repeated keys, no whitespace), which is what
// every tool result is.
//
// The slices are indexed by field; only the entries of lists are used.
type fill struct {
	fields []field
	lists  []int // the fields that are non-empty lists, in field order
	base   truncation
	s      resultShape

	kept    []int
	overCap []bool  // the list's first entry does not fit, with every other list empty
	prefix  [][]int // prefix[i][k]: bytes of list i's first k entries, separators included
	units   [][]int // units[i][k]: distinct unit values in list i's first k entries, for the paged list of a unit-limited tool
	fixed   int     // bytes of everything but the lists' entries, the notice and next_cursor
	cursor  int     // bytes of the next_cursor member, written unless dropped
	hasNext bool    // the result carries next_cursor
	// pagedFound: the result has a top-level list named by the tool's pages.
	// Without one, the cursor could ride any list, so shortening any list
	// drops it rather than letting it skip the cut entries.
	pagedFound bool
	// countIdx is the member that counts the paged list's entries (the tool's
	// pageCount), written as the kept count so it agrees with the list; -1
	// when there is none. paged is the paged list's field.
	countIdx, countMember, paged int
}

func newFill(fields []field, base truncation, s resultShape) *fill {
	n := len(fields)
	f := &fill{fields: fields, base: base, s: s,
		kept: make([]int, n), overCap: make([]bool, n), prefix: make([][]int, n), units: make([][]int, n), countIdx: -1, paged: -1}
	for i, fl := range fields {
		if fl.full != nil && fl.key == s.pages {
			f.paged = i
		}
	}
	f.fixed = 1 + len(`"`+truncatedKey+`":`) + 1 // the braces and the notice's key
	for i, fl := range fields {
		kb, _ := json.Marshal(fl.key)
		member := len(kb) + 1 + 1 // key, ':' and the trailing ','
		if fl.full != nil && fl.key == s.pages {
			f.pagedFound = true
		}
		switch {
		case fl.key == "next_cursor":
			// Counted on its own and never refilled, whatever its value.
			f.hasNext, f.cursor = true, member+len(fl.raw)
			continue
		case s.count != "" && fl.key == s.count && fl.full == nil && f.paged >= 0:
			// Counted on its own: its value is the paged list's kept count.
			f.countIdx, f.countMember = i, member
			continue
		case fl.full == nil:
			f.fixed += member + len(fl.raw)
		default:
			f.fixed += member + 2 // the brackets
		}
		if len(fl.full) == 0 {
			continue
		}
		f.lists = append(f.lists, i)
		p := make([]int, 1, len(fl.full))
		for k, e := range fl.full {
			next := p[k] + len(e)
			if k > 0 {
				next++ // the separator
			}
			p = append(p, next)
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
	out := make([]int, 1, len(entries))
	seen := map[string]bool{}
	for _, e := range entries {
		var m map[string]json.RawMessage
		if json.Unmarshal(e, &m) == nil {
			seen[string(m[key])] = true
		}
		out = append(out, len(seen))
	}
	return out
}

// stateOf is the response_truncated object for the given kept counts and
// flags. A flag shows only while its list is empty.
func (f *fill) stateOf(kept []int, overCap []bool) truncation {
	t := truncation{ResultBytes: f.base.ResultBytes, MaxBytes: f.base.MaxBytes}
	for _, i := range f.lists {
		n, total := kept[i], len(f.fields[i].full)
		if n == total {
			continue
		}
		c := listCut{Field: f.fields[i].key, Kept: n, Total: total, EntryOverCap: overCap[i] && n == 0, limit: n}
		if u := f.units[i]; u != nil {
			c.limit = 0
			if units := u[total]; units > 1 {
				// The units the kept entries cover, fewer than the list holds, so
				// the request always shrinks.
				c.limit = max(1, min(u[n], units-1))
			}
		}
		t.Lists = append(t.Lists, c)
		if f.hasNext && (f.fields[i].key == f.s.pages || !f.pagedFound) {
			t.NextCursorDropped = true
		}
	}
	t.HowToPage = howToPage(t, f.s)
	return t
}

// sizeOf is the length encodeFields gives the result for the given kept
// counts and flags, counted without writing the lists.
func (f *fill) sizeOf(kept []int, overCap []bool) int {
	t := f.stateOf(kept, overCap)
	tb, _ := json.Marshal(t)
	n := f.fixed + len(tb)
	for _, i := range f.lists {
		n += f.prefix[i][kept[i]]
	}
	if f.hasNext && !t.NextCursorDropped {
		n += f.cursor
	}
	if f.countIdx >= 0 {
		n += f.countMember + len(strconv.Itoa(kept[f.paged]))
	}
	return n
}

func (f *fill) state() truncation { return f.stateOf(f.kept, f.overCap) }

func (f *fill) size() int { return f.sizeOf(f.kept, f.overCap) }

// encode writes the result for the current kept counts.
func (f *fill) encode() []byte {
	out := make([]field, len(f.fields))
	copy(out, f.fields)
	for _, i := range f.lists {
		out[i].list = out[i].full[:f.kept[i]:f.kept[i]]
	}
	if f.countIdx >= 0 {
		out[f.countIdx].raw = json.RawMessage(strconv.Itoa(f.kept[f.paged]))
	}
	return encodeFields(out, f.state())
}

// run fills the lists from the empty state, accepting each entry whose
// resulting state fits, and reports whether the final state fits. The empty
// state itself may be over the cap while a state holding data is not: a list
// that becomes complete drops its part of the notice.
func (f *fill) run() bool {
	f.flagEntriesOverCap()
	blocked := make([]bool, len(f.fields))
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
			return f.size() <= f.base.MaxBytes
		}
		f.kept[next]++
		if f.size() > f.base.MaxBytes {
			f.kept[next]--
			blocked[next] = true
			continue
		}
		// The notice changed with this entry (a list that becomes complete drops
		// its part of it), so a stopped list may fit now: retry them all.
		clear(blocked)
	}
}

// flagEntriesOverCap flags each list whose first entry does not fit with
// every other list empty and flagged, the longest form their notice can take,
// so a list's flag does not depend on the order lists are probed in. A
// flagged list is still filled like the others, and its flag shows only while
// it stays empty: once another list completes, that entry may fit.
func (f *fill) flagEntriesOverCap() {
	others := make([]bool, len(f.fields))
	probe := make([]int, len(f.fields))
	for _, i := range f.lists {
		others[i] = true
	}
	for _, i := range f.lists {
		others[i], probe[i] = false, 1
		f.overCap[i] = f.sizeOf(probe, others) > f.base.MaxBytes
		others[i], probe[i] = true, 0
	}
}
