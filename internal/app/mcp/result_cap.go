package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// maxResultBytes caps the JSON payload of one tool result before fencing.
// Fence escaping can still grow the final text, so it bounds the payload, not
// the bytes sent. A result is read by an LLM with a finite context window, so
// an oversized one is shortened and flagged rather than sent whole.
const maxResultBytes = 100 << 10

// truncatedKey names the object an over-cap result carries to say what was cut.
const truncatedKey = "response_truncated"

// listCut is one top-level list capResult shortened. EntryOverCap is set when
// the list kept nothing because its first entry alone, with every other list
// emptied, is over the cap; a list emptied only to make room for the others
// does not set it.
type listCut struct {
	Field        string `json:"field"`
	Kept         int    `json:"kept"`
	Total        int    `json:"total"`
	EntryOverCap bool   `json:"entry_over_cap,omitempty"`
}

// truncation is the response_truncated object.
type truncation struct {
	ResultBytes int       `json:"result_bytes"`
	MaxBytes    int       `json:"max_bytes"`
	Lists       []listCut `json:"lists,omitempty"`
	// NextCursorDropped: the paged list was shortened, so its next_cursor would
	// skip the dropped entries and is left out.
	NextCursorDropped bool   `json:"next_cursor_dropped,omitempty"`
	HowToPage         string `json:"how_to_page"`
}

// detailTools names the tool that reads one entry of a list in full, for an
// entry too large to list.
var detailTools = map[string]string{
	"findings": "get_finding_context",
	"assets":   "get_asset_context",
	"nodes":    "get_asset_context",
}

// resultShape is what capResult knows of the call that produced a result: the
// arguments the call's form takes, so the advice names only arguments that
// work, the list its cursor pages, and what that list's limit counts.
type resultShape struct {
	args map[string]bool
	// set are the arguments the call passed: narrowing advice names the others.
	set   map[string]bool
	pages string
	// unit is the entry key whose distinct values limit counts (accounts for
	// list_note_suggestions); empty when limit counts entries.
	unit string
	// unpaged is the advice for a form of the tool that takes no cursor.
	unpaged string
}

// shapeOf is the shape of one call of t. A form of the tool its cursor does not
// page (pagedWhen false) takes neither cursor nor limit.
func shapeOf(t tool, callArgs map[string]any) resultShape {
	s := resultShape{args: map[string]bool{}, set: map[string]bool{}, pages: t.pages, unit: t.pageUnit}
	props, _ := t.InputSchema["properties"].(map[string]any)
	for k := range props {
		s.args[k] = true
	}
	for k, v := range callArgs {
		if v != nil && v != "" {
			s.set[k] = true
		}
	}
	if t.pagedWhen != nil && !t.pagedWhen(callArgs) {
		s.pages, s.unpaged = "", t.unpagedHint
		delete(s.args, "cursor")
		delete(s.args, "limit")
	}
	return s
}

// filters are the narrowing arguments the call did not already pass: every
// argument but its paging ones.
func (s resultShape) filters() []string {
	var out []string
	for k := range s.args {
		switch k {
		case "cursor", "limit", "max_nodes", "max_edges", "include_details":
		default:
			if !s.set[k] {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// field is one top-level member of a result object, in its original order.
type field struct {
	key  string
	raw  json.RawMessage
	list []json.RawMessage // set when raw is an array
	full []json.RawMessage // the list before shortening
}

// capResult returns a tool result's JSON text, at most maxResultBytes. It
// never cuts bytes: an over-cap result keeps its other members in their
// order, its top-level lists are shortened in proportion until it fits, and a
// response_truncated object, last, says what was cut and how to read the rest
// with the arguments this call's form takes. A result with no list to shorten
// is replaced by that object alone. The notice repeats it for the caller to
// send outside the fence, so data inside the fence cannot fake or hide it.
func capResult(payload []byte, s resultShape) (text, notice string) {
	if len(payload) <= maxResultBytes {
		return string(payload), ""
	}
	t := truncation{ResultBytes: len(payload), MaxBytes: maxResultBytes}
	if fields, ok := decodeFields(payload); ok {
		if out, ok := shrinkLists(fields, &t, s); ok {
			return string(out), noticeFor(t)
		}
	}
	t.Lists, t.NextCursorDropped = nil, false
	t.HowToPage = "the result has no list that could be shortened to fit, so none of it is shown: " + narrowing(s)
	return string(encodeFields(nil, t)), noticeFor(t)
}

// decodeFields reads payload as a JSON object, keeping its members' order; a
// top-level array becomes the object's items. It reports false for any other
// value.
func decodeFields(payload []byte) ([]field, bool) {
	payload = bytes.TrimSpace(payload)
	if len(payload) > 0 && payload[0] == '[' {
		var list []json.RawMessage
		if err := json.Unmarshal(payload, &list); err != nil {
			return nil, false
		}
		return []field{{key: "items", list: list, full: list}}, true
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	var fields []field
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, _ := tok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		f := field{key: key, raw: raw}
		if len(raw) > 0 && raw[0] == '[' {
			if err := json.Unmarshal(raw, &f.list); err != nil {
				return nil, false
			}
			f.full = f.list
		}
		fields = append(fields, f)
	}
	return fields, true
}

// encodeFields writes the fields in order, then the response_truncated object.
// next_cursor is left out when the truncation dropped it.
func encodeFields(fields []field, t truncation) []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for _, f := range fields {
		if t.NextCursorDropped && f.key == "next_cursor" {
			continue
		}
		kb, _ := json.Marshal(f.key)
		b.Write(kb)
		b.WriteByte(':')
		if f.list == nil {
			b.Write(f.raw)
		} else {
			b.WriteByte('[')
			for i, e := range f.list {
				if i > 0 {
					b.WriteByte(',')
				}
				b.Write(e)
			}
			b.WriteByte(']')
		}
		b.WriteByte(',')
	}
	b.WriteString(`"` + truncatedKey + `":`)
	tb, _ := json.Marshal(t)
	b.Write(tb)
	b.WriteByte('}')
	return b.Bytes()
}

// shareScale is the resolution of the share of each list that is kept.
const shareScale = 1 << 20

// shrinkLists shortens every non-empty top-level list to the same share of its
// length, the largest share that fits with the response_truncated object, so no
// list is wiped while another stays whole. next_cursor is dropped only when the
// list it pages is shortened.
func shrinkLists(fields []field, t *truncation, s resultShape) ([]byte, bool) {
	var lists []int
	for i, f := range fields {
		if len(f.full) > 0 {
			lists = append(lists, i)
		}
	}
	if len(lists) == 0 {
		return nil, false
	}
	hasCursor := slices.ContainsFunc(fields, func(f field) bool { return f.key == "next_cursor" })
	// A list whose first entry alone is over the cap can show nothing; it is
	// emptied up front so it does not drag the other lists' share to 0.
	overCap := map[int]bool{}
	for _, i := range lists {
		overCap[i] = entryOverCap(fields, fields[i].key)
	}
	encode := func(share int) []byte {
		*t = truncation{ResultBytes: t.ResultBytes, MaxBytes: t.MaxBytes}
		for _, i := range lists {
			// Rounded up, so a short list keeps its entries until the share reaches 0.
			n := (len(fields[i].full)*share + shareScale - 1) / shareScale
			if overCap[i] {
				n = 0
			}
			fields[i].list = fields[i].full[:n:n]
			if n < len(fields[i].full) {
				t.Lists = append(t.Lists, listCut{Field: fields[i].key, Kept: n, Total: len(fields[i].full), EntryOverCap: overCap[i]})
				if hasCursor && fields[i].key == s.pages {
					t.NextCursorDropped = true
				}
			}
		}
		t.HowToPage = howToPage(fields, *t, s)
		return encodeFields(fields, *t)
	}
	// Encoded size grows with the share, so the largest share that fits is found by bisection.
	share := sort.Search(shareScale, func(sh int) bool { return len(encode(sh)) > maxResultBytes }) - 1
	if share < 0 {
		return nil, false
	}
	out := encode(share)
	if len(out) > maxResultBytes {
		return nil, false
	}
	return out, true
}

// entryOverCap reports whether the first entry of the named list alone, with
// every other list emptied, is over the cap.
func entryOverCap(fields []field, name string) bool {
	probe := make([]field, len(fields))
	for i, f := range fields {
		probe[i] = f
		if f.full != nil {
			probe[i].list = f.full[:0:0]
			if f.key == name {
				probe[i].list = f.full[:1:1]
			}
		}
	}
	return len(encodeFields(probe, truncation{})) > maxResultBytes
}

// howToPage says, for each shortened list, what to send next to read what it
// left out, naming only arguments the call's form takes.
func howToPage(fields []field, t truncation, s resultShape) string {
	parts := make([]string, len(t.Lists))
	for i, c := range t.Lists {
		parts[i] = fmt.Sprintf("%s keeps %d of %d entries: %s", c.Field, c.Kept, c.Total, readRest(fields, c, t, s))
	}
	return "the result was over the response cap; " + strings.Join(parts, "; ")
}

// readRest is the advice for one shortened list.
func readRest(fields []field, c listCut, t truncation, s resultShape) string {
	if c.EntryOverCap {
		msg := "one entry alone is over the cap"
		if tool, ok := detailTools[c.Field]; ok {
			msg += ", so read entries one at a time with " + tool
		}
		return msg + "; " + narrowing(s)
	}
	limit := c.Kept
	if c.Field == s.pages && s.unit != "" {
		limit = unitLimit(fields, c.Field, s.unit)
	}
	switch {
	case c.Kept == 0:
		return "emptied to make room for the other lists; " + narrowing(s)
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

// unitLimit converts the kept entries of a list whose limit counts distinct
// values of unit into a limit in that unit: the units the kept entries cover,
// at least 1 and fewer than the units in the whole list, so the request always
// shrinks. It is 0 when the whole list is one unit, which no limit shrinks.
func unitLimit(fields []field, name, unit string) int {
	units := func(entries []json.RawMessage) int {
		seen := map[string]bool{}
		for _, e := range entries {
			var m map[string]any
			if json.Unmarshal(e, &m) == nil {
				seen[fmt.Sprint(m[unit])] = true
			}
		}
		return len(seen)
	}
	for _, f := range fields {
		if f.key == name {
			if total := units(f.full); total > 1 {
				return max(1, min(units(f.list), total-1))
			}
			return 0
		}
	}
	return 0
}

// narrowing names what narrows this call's result.
func narrowing(s resultShape) string {
	if s.unpaged != "" {
		return s.unpaged
	}
	if s.args["since"] {
		return "narrow since (a shorter window) or the filters"
	}
	if f := s.filters(); len(f) > 0 {
		return "narrow the call with " + strings.Join(f, ", ")
	}
	return "this tool takes no further argument that narrows it, so ask for less with a more specific tool"
}

// noticeFor is the text sent beside the fence when a result was truncated.
func noticeFor(t truncation) string {
	return fmt.Sprintf("[truncated: result was %d bytes, over the %d-byte cap; %s.]", t.ResultBytes, t.MaxBytes, t.HowToPage)
}
