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

// listCut is one top-level list capResult shortened. EntryOverCap is set only
// when the list's first entry alone does not fit with every other list empty;
// a list left empty because the others filled the room does not set it.
type listCut struct {
	Field        string `json:"field"`
	Kept         int    `json:"kept"`
	Total        int    `json:"total"`
	EntryOverCap bool   `json:"entry_over_cap,omitempty"`
	// limit is the limit to advise, in the unit the tool's limit counts; 0
	// when no smaller limit would shrink the list. It is not on the wire.
	limit int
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

// nonNarrowing are arguments that page or reshape a result without narrowing
// what it covers, so advice never offers them as filters.
var nonNarrowing = map[string]bool{
	"cursor": true, "limit": true, "max_nodes": true, "max_edges": true, "max_bytes": true,
	"include_details": true, "include_resolved": true, "sort": true,
}

// resultShape is what capResult knows of the call that produced a result: the
// arguments its form takes and the ones it passed, so advice names only
// arguments that work and are not already in the call, the list its cursor
// pages, and what that list's limit counts.
type resultShape struct {
	args map[string]bool
	set  map[string]bool
	// callArgs are the call's own arguments, for a tool's narrow.
	callArgs map[string]any
	pages    string
	// unit is the entry key whose distinct values limit counts (accounts for
	// list_note_suggestions); empty when limit counts entries.
	unit string
	// count is the top-level member that counts the entries of the paged
	// list; a cut rewrites it to the kept count.
	count string
	// narrow, when set, is the tool's own narrowing advice for a call.
	narrow func(args map[string]any) string
}

// shapeOf is the shape of one call of t. A form of the tool its cursor does not
// page (pagesFor "") takes neither cursor nor limit.
func shapeOf(t tool, callArgs map[string]any) resultShape {
	s := resultShape{args: map[string]bool{}, set: map[string]bool{}, callArgs: callArgs, pages: t.pages, unit: t.pageUnit, count: t.pageCount, narrow: t.narrow}
	props, _ := t.InputSchema["properties"].(map[string]any)
	for k := range props {
		s.args[k] = true
	}
	for k, v := range callArgs {
		if argSet(v) {
			s.set[k] = true
		}
	}
	if t.pagesFor != nil {
		s.pages = t.pagesFor(callArgs)
	}
	if t.pagesFor != nil && s.pages == "" {
		delete(s.args, "cursor")
		delete(s.args, "limit")
	}
	return s
}

// argSet reports whether an argument value narrows anything: absent, empty,
// false and 0 are the defaults, not filters.
func argSet(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case string:
		return v != ""
	case bool:
		return v
	case float64:
		return v != 0
	case int:
		return v != 0
	}
	return true
}

// filters are the narrowing arguments the call did not already pass.
func (s resultShape) filters() []string {
	var out []string
	for k := range s.args {
		if !nonNarrowing[k] && !s.set[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// field is one top-level member of a result object, in its original order.
// full is the list as the tool returned it, and list what encodeFields writes
// for it. Both are nil for a member that is not a list, which encodeFields
// writes from raw; an empty list is non-nil and written as [].
type field struct {
	key  string
	raw  json.RawMessage
	list []json.RawMessage
	full []json.RawMessage
}

// capResult returns a tool result's JSON text, at most maxResultBytes. It
// never cuts bytes: an over-cap result keeps its other members in their
// order, its top-level lists are refilled from empty one entry at a time,
// always into the list holding the fewest, while the next entry still fits
// (see fill), and a response_truncated object, last, says what was cut and how
// to read the rest with the arguments this call's form takes. When nothing
// can be shown, the result is replaced by that object alone, which says why.
// The notice repeats it for the caller to send outside the fence, so data
// inside the fence cannot fake or hide it.
func capResult(payload []byte, s resultShape) (text, notice string) {
	return capResultWithLimit(payload, s, maxResultBytes)
}

// capResultWithLimit applies the same structural cap at a caller-selected
// payload size. The fence is outside this limit and may add bytes.
func capResultWithLimit(payload []byte, s resultShape, maxBytes int) (text, notice string) {
	if maxBytes <= 0 {
		maxBytes = maxResultBytes
	}
	maxBytes = max(2048, min(maxBytes, maxResultBytes))
	if len(payload) <= maxBytes {
		return string(payload), ""
	}
	t := truncation{ResultBytes: len(payload), MaxBytes: maxBytes}
	fields, ok := decodeFields(payload)
	switch {
	case !ok:
		t.HowToPage = "the result is one value with no list to shorten, so none of it is shown: " + narrowing(s)
	case !slices.ContainsFunc(fields, func(f field) bool { return len(f.full) > 0 }):
		t.HowToPage = fmt.Sprintf("the result has no list to shorten, and its field %s alone is %d bytes, so none of it is shown: %s",
			largestField(fields), len(fieldRaw(fields, largestField(fields))), narrowing(s))
	default:
		f := newFill(fields, t, s)
		if f.run() {
			return string(f.encode()), noticeFor(f.state())
		}
		name := largestField(fields)
		t.HowToPage = fmt.Sprintf("even with every list emptied the result is over the cap: its field %s alone is %d bytes, so none of it is shown: %s",
			name, len(fieldRaw(fields, name)), narrowing(s))
	}
	// A context result's first field is its epistemic boundary. Even when a
	// nested section leaves no room for the rest, retain that boundary rather
	// than returning only a truncation notice.
	if len(fields) > 0 && fields[0].key == "honesty" && fields[0].list == nil {
		out := encodeFields(fields[:1], t)
		if len(out) <= maxBytes {
			return string(out), noticeFor(t)
		}
		fallback := field{key: "honesty", raw: json.RawMessage(`{"known":false,"reason":"the honesty object exceeded the cap; no safety conclusions can be drawn"}`)}
		out = encodeFields([]field{fallback}, t)
		if len(out) <= maxBytes {
			return string(out), noticeFor(t)
		}
	}
	return string(encodeFields(nil, t)), noticeFor(t)
}

// largestField names the non-list member with the longest encoding.
func largestField(fields []field) string {
	name, size := "", -1
	for _, f := range fields {
		if f.full == nil && len(f.raw) > size {
			name, size = f.key, len(f.raw)
		}
	}
	return name
}

func fieldRaw(fields []field, name string) json.RawMessage {
	for _, f := range fields {
		if f.key == name {
			return f.raw
		}
	}
	return nil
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
// next_cursor is left out when the truncation dropped it. fill.size counts the
// same bytes without writing them; the two must agree.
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

// narrowing names what narrows this call's result.
func narrowing(s resultShape) string {
	if s.narrow != nil {
		return s.narrow(s.callArgs)
	}
	if s.args["since"] {
		return "narrow since (a shorter window) or the filters"
	}
	if f := s.filters(); len(f) > 0 {
		return "narrow the call with " + strings.Join(f, ", ")
	}
	return "this tool takes no further argument that narrows it, so ask for less with a more specific tool"
}

// howToPage says, for each shortened list, what to send next to read what it
// left out, naming only arguments the call's form takes.
func howToPage(t truncation, s resultShape) string {
	parts := make([]string, len(t.Lists))
	for i, c := range t.Lists {
		parts[i] = fmt.Sprintf("%s keeps %d of %d entries: %s", c.Field, c.Kept, c.Total, readRest(c, t, s))
	}
	return "the result was over the response cap; " + strings.Join(parts, "; ")
}

// readRest is the advice for one shortened list.
func readRest(c listCut, t truncation, s resultShape) string {
	switch {
	case c.EntryOverCap:
		msg := "one entry alone is over the cap"
		if tool, ok := detailTools[c.Field]; ok {
			msg += ", so read entries one at a time with " + tool
		}
		return msg + "; " + narrowing(s)
	case c.Kept == 0:
		return "the other lists' entries left no room; " + narrowing(s)
	case c.limit == 0:
		// One unit holds every entry: a smaller limit cannot shrink it.
		return narrowing(s)
	case c.Field == s.pages && s.args["cursor"] && s.args["limit"]:
		if t.NextCursorDropped {
			return fmt.Sprintf("next_cursor was left out because it would skip the dropped entries; call again with the same cursor and limit=%d, then page on with next_cursor", c.limit)
		}
		return fmt.Sprintf("call again with limit=%d and page on with next_cursor", c.limit)
	case (c.Field == "nodes" || c.Field == "edges") && s.args["max_nodes"]:
		return fmt.Sprintf("call again with max_%s=%d, or a narrower query", c.Field, c.Kept)
	case s.args["limit"] && c.Field == s.pages, s.args["limit"] && s.pages == "":
		return fmt.Sprintf("call again with limit=%d, or %s", c.limit, narrowing(s))
	}
	return narrowing(s)
}

// noticeFor is the text sent beside the fence when a result was truncated.
func noticeFor(t truncation) string {
	return fmt.Sprintf("[truncated: result was %d bytes, over the %d-byte cap; %s.]", t.ResultBytes, t.MaxBytes, t.HowToPage)
}
