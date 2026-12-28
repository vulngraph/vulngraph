package invariants

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
)

// Strip returns a copy of doc with every key in ignore removed at any depth.
func Strip(doc any, ignore []string) any {
	switch x := doc.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, v := range x {
			if !slices.Contains(ignore, k) {
				out[k] = Strip(v, ignore)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, v := range x {
			out[i] = Strip(v, ignore)
		}
		return out
	}
	return doc
}

// Diff is "" when a and b are deeply equal after Strip, else the first path
// at which they differ.
func Diff(a, b any, ignore []string) string {
	return diff(Strip(a, ignore), Strip(b, ignore), "$")
}

func diff(a, b any, at string) string {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			return at + ": object vs " + kind(b)
		}
		keys := map[string]bool{}
		for k := range x {
			keys[k] = true
		}
		for k := range y {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			av, aok := x[k]
			bv, bok := y[k]
			if aok != bok && (proseNote(k, av) || proseNote(k, bv)) {
				continue
			}
			if aok != bok {
				return fmt.Sprintf("%s.%s: present in only one (%v / %v)", at, k, short(av), short(bv))
			}
			if d := diff(av, bv, at+"."+k); d != "" {
				return d
			}
		}
		return ""
	case []any:
		y, ok := b.([]any)
		if !ok {
			return at + ": array vs " + kind(b)
		}
		if len(x) != len(y) {
			return fmt.Sprintf("%s: %d items vs %d", at, len(x), len(y))
		}
		for i := range x {
			if d := diff(x[i], y[i], fmt.Sprintf("%s[%d]", at, i)); d != "" {
				return d
			}
		}
		return ""
	}
	aj, aerr := json.Marshal(a)
	bj, berr := json.Marshal(b)
	if (aerr == nil && berr == nil && !bytes.Equal(aj, bj)) || ((aerr != nil || berr != nil) && !reflect.DeepEqual(a, b)) {
		return fmt.Sprintf("%s: %v vs %v", at, short(a), short(b))
	}
	return ""
}

// proseNote reports whether a key one side alone carries is guidance written
// for a reader (an MCP tool's budget_note, a hint), not part of the answer.
// A flag or a number only one side carries is never prose.
func proseNote(k string, v any) bool {
	if _, ok := v.(string); !ok {
		return false
	}
	for _, s := range []string{"note", "notice", "hint", "advice", "guidance"} {
		if k == s || strings.HasSuffix(k, "_"+s) {
			return true
		}
	}
	return false
}

// Unwrap returns the list an MCP tool wraps a REST list response in: when b
// is a bare array and a is an object holding exactly one array, that array.
// Otherwise a unchanged.
func Unwrap(a, b any) any {
	if _, isList := b.([]any); !isList {
		return a
	}
	obj, ok := a.(map[string]any)
	if !ok {
		return a
	}
	var only any
	n := 0
	for _, v := range obj {
		if _, isList := v.([]any); isList {
			only = v
			n++
		}
	}
	if n == 1 {
		return only
	}
	return a
}

func kind(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case nil:
		return "null"
	}
	return fmt.Sprintf("%T", v)
}

func short(v any) string {
	b, _ := json.Marshal(v)
	if len(b) > 120 {
		return string(b[:120]) + "…"
	}
	return string(b)
}

// Keys are the values at key in every object of the list at path.
func Keys(doc any, path, key string) []string {
	var out []string
	p := path + "[*]." + key
	if path == "" || path == "$" {
		p = "[*]." + key
	}
	for _, m := range Resolve(doc, p) {
		out = append(out, fmt.Sprint(m.Value))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// SetDiff describes how two key sets differ, "" when equal (or, with
// subset, when every key of a is in b).
func SetDiff(a, b []string, subset bool) string {
	var missing, extra []string
	for _, k := range a {
		if !slices.Contains(b, k) {
			missing = append(missing, k)
		}
	}
	if !subset {
		for _, k := range b {
			if !slices.Contains(a, k) {
				extra = append(extra, k)
			}
		}
	}
	if len(missing) == 0 && len(extra) == 0 {
		return ""
	}
	return fmt.Sprintf("only in A: [%s]; only in B: [%s]", strings.Join(missing, ", "), strings.Join(extra, ", "))
}

// LowerBound reports whether a document says its counts are floors: any
// truncated, lower_bound or *_lower_bound key set true.
func LowerBound(doc any) bool {
	found := false
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				if b, ok := child.(bool); ok && b && (k == "truncated" || k == "lower_bound" || strings.HasSuffix(k, "_lower_bound") || strings.HasSuffix(k, "_truncated")) {
					found = true
				}
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(doc)
	return found
}
