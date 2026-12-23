package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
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

// listCut is one top-level list capResult shortened.
type listCut struct {
	Field string `json:"field"`
	Kept  int    `json:"kept"`
	Total int    `json:"total"`
}

// truncation is the response_truncated object.
type truncation struct {
	ResultBytes int       `json:"result_bytes"`
	MaxBytes    int       `json:"max_bytes"`
	Lists       []listCut `json:"lists,omitempty"`
	// NextCursorDropped: the page was shortened, so its next_cursor would skip
	// the dropped entries and is left out.
	NextCursorDropped bool   `json:"next_cursor_dropped,omitempty"`
	HowToPage         string `json:"how_to_page"`
}

// field is one top-level member of a result object, in its original order.
type field struct {
	key  string
	raw  json.RawMessage
	list []json.RawMessage // set when raw is an array
}

// capResult returns a tool result's JSON text, at most maxResultBytes. It
// never cuts bytes: an over-cap result keeps its other members in their
// order, its largest top-level lists are shortened until it fits, and a
// response_truncated object, last, says what was cut and how to page. A
// result with no list to shorten is replaced by that object alone. The notice
// repeats it for the caller to send outside the fence, so data inside the
// fence cannot fake or hide it.
func capResult(payload []byte) (text, notice string) {
	if len(payload) <= maxResultBytes {
		return string(payload), ""
	}
	t := truncation{ResultBytes: len(payload), MaxBytes: maxResultBytes}
	if fields, ok := decodeFields(payload); ok {
		if out, ok := shrinkLists(fields, &t); ok {
			return string(out), noticeFor(t)
		}
	}
	t.Lists, t.NextCursorDropped = nil, false
	t.HowToPage = "the result has no list that could be shortened to fit, so none of it is shown: " +
		"narrow the query (filters, a smaller limit, max_nodes or max_edges)"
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
		return []field{{key: "items", list: list}}, true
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
		}
		fields = append(fields, f)
	}
	return fields, true
}

// encodeFields writes the fields in order, then the response_truncated object.
func encodeFields(fields []field, t truncation) []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for _, f := range fields {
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

// shrinkLists shortens the top-level lists, largest first, until the result
// with its response_truncated object fits. Each list is cut to the longest
// prefix that fits; one that does not fit even empty is emptied and the next
// is tried.
func shrinkLists(fields []field, t *truncation) ([]byte, bool) {
	kept := fields[:0:0]
	for _, f := range fields {
		if f.key == "next_cursor" {
			t.NextCursorDropped = true
			continue
		}
		kept = append(kept, f)
	}
	fields = kept
	for {
		i := largestList(fields)
		if i < 0 {
			return nil, false
		}
		list := fields[i].list
		t.Lists = append(t.Lists, listCut{Field: fields[i].key, Total: len(list)})
		encode := func(n int) []byte {
			fields[i].list = list[:n:n]
			t.Lists[len(t.Lists)-1].Kept = n
			t.HowToPage = howToPage(*t)
			return encodeFields(fields, *t)
		}
		// Encoded size grows with n, so the longest prefix that fits is found by bisection.
		n := sort.Search(len(list)+1, func(n int) bool { return len(encode(n)) > maxResultBytes }) - 1
		if n >= 0 {
			return encode(n), true
		}
		encode(0)
	}
}

// largestList is the index of the non-empty list with the longest encoding,
// or -1 when there is none.
func largestList(fields []field) int {
	best, size := -1, -1
	for i, f := range fields {
		if len(f.list) == 0 {
			continue
		}
		n := len(f.list) - 1 + 2 // separators and brackets
		for _, e := range f.list {
			n += len(e)
		}
		if n > size {
			best, size = i, n
		}
	}
	return best
}

// howToPage says what to send next to read what a truncated result left out.
func howToPage(t truncation) string {
	cuts := make([]string, len(t.Lists))
	for i, c := range t.Lists {
		cuts[i] = fmt.Sprintf("%s keeps %d of %d entries", c.Field, c.Kept, c.Total)
	}
	msg := "the result was over the response cap, so " + strings.Join(cuts, ", ") + ". "
	limit := max(t.Lists[0].Kept, 1)
	if t.NextCursorDropped {
		return msg + fmt.Sprintf("next_cursor was left out because it would skip the dropped entries: "+
			"call again with the same cursor and limit=%d (or narrower filters), then page with next_cursor", limit)
	}
	return msg + fmt.Sprintf("call again with limit=%d or narrower filters to read the rest", limit)
}

// noticeFor is the text sent beside the fence when a result was truncated.
func noticeFor(t truncation) string {
	return fmt.Sprintf("[truncated: result was %d bytes, over the %d-byte cap; %s.]", t.ResultBytes, t.MaxBytes, t.HowToPage)
}
