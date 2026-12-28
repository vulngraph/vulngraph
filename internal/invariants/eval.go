package invariants

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/invariants/estate"
)

// Match is one concrete value a class path resolved to in a document.
type Match struct {
	Path    string // concrete: items[3].finding_count
	Value   any
	indexes []int
	// owner is the id of the nearest enclosing object that names one (id,
	// asset_id, resource_id), "" at the root.
	owner string
}

// Resolve finds every value at a class path ([*] for any array item, .* for
// any map value, $ for the root).
func Resolve(doc any, path string) []Match {
	if path == "$" {
		return []Match{{Path: "$", Value: doc}}
	}
	var out []Match
	resolve(doc, segments(path), "", nil, "", &out)
	return out
}

func segments(path string) []string {
	var segs []string
	for _, part := range strings.Split(path, ".") {
		for strings.HasSuffix(part, "[*]") {
			// items[*][*] → items, [*], [*]
			base := strings.TrimSuffix(part, "[*]")
			n := 1
			for strings.HasSuffix(base, "[*]") {
				base = strings.TrimSuffix(base, "[*]")
				n++
			}
			if base != "" {
				segs = append(segs, base)
			}
			for range n {
				segs = append(segs, "[*]")
			}
			part = ""
		}
		if part != "" {
			segs = append(segs, part)
		}
	}
	return segs
}

var ownerKeys = []string{"id", "asset_id", "resource_id"}

func ownerOf(v any, current string) string {
	if obj, ok := v.(map[string]any); ok {
		for _, k := range ownerKeys {
			if s, ok := obj[k].(string); ok && s != "" {
				return s
			}
		}
	}
	return current
}

func resolve(v any, segs []string, at string, idx []int, owner string, out *[]Match) {
	owner = ownerOf(v, owner)
	if len(segs) == 0 {
		*out = append(*out, Match{Path: at, Value: v, indexes: slices.Clone(idx), owner: owner})
		return
	}
	seg, rest := segs[0], segs[1:]
	switch seg {
	case "[*]":
		arr, ok := v.([]any)
		if !ok {
			return
		}
		for i, item := range arr {
			resolve(item, rest, at+"["+strconv.Itoa(i)+"]", append(idx, i), owner, out)
		}
	case "*":
		obj, ok := v.(map[string]any)
		if !ok {
			return
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			resolve(obj[k], rest, dot(at, k), idx, owner, out)
		}
	default:
		obj, ok := v.(map[string]any)
		if !ok {
			return
		}
		child, ok := obj[seg]
		if !ok {
			return
		}
		resolve(child, rest, dot(at, seg), idx, owner, out)
	}
}

func dot(at, k string) string {
	if at == "" {
		return k
	}
	return at + "." + k
}

// Companion resolves a class's companion path for one match: its first [*]
// take the match's item indexes.
func Companion(doc any, companion string, m Match) (any, bool) {
	if companion == "$" {
		return doc, true
	}
	v := doc
	i := 0
	for _, seg := range segments(companion) {
		switch seg {
		case "[*]":
			arr, ok := v.([]any)
			if !ok || i >= len(m.indexes) || m.indexes[i] >= len(arr) {
				return nil, false
			}
			v = arr[m.indexes[i]]
			i++
		default:
			obj, ok := v.(map[string]any)
			if !ok {
				return nil, false
			}
			if v, ok = obj[seg]; !ok {
				return nil, false
			}
		}
	}
	return v, true
}

// SaysMeasured reports whether a companion value says the value beside it
// was fully measured. An absent companion says nothing to the contrary, so
// it reads as measured: a degraded subject's zero left without one fails K1,
// and an omitted unknown_reason on a clean twin passes K3.
func SaysMeasured(mode string, v any, present bool) bool {
	if !present {
		return true
	}
	switch mode {
	case ModeKnown, ModeComplete:
		b, _ := v.(bool)
		return b
	case ModeLowerBound:
		b, _ := v.(bool)
		return !b
	case ModeUnknownReason:
		s, _ := v.(string)
		return s == ""
	}
	return true
}

// IsZero is 0 or [] (or an empty object, a map of counts with none).
func IsZero(v any) bool {
	switch x := v.(type) {
	case float64:
		return x == 0
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	case nil:
		return true
	}
	return false
}

func positive(v any) bool {
	switch x := v.(type) {
	case float64:
		return x > 0
	case []any:
		return len(x) > 0
	}
	return false
}

// Violation is one failed knownness check.
type Violation struct {
	Check   string `json:"check"` // K1, K2, K3
	ID      string `json:"id"`    // the exemption id
	Surface string `json:"surface"`
	Path    string `json:"path"`
	Subject string `json:"subject"`
	Detail  string `json:"detail"`
}

// Subjects tells the checks which subject a value is about.
type Subjects struct {
	Manifest estate.Manifest
	// twins are the subjects some other subject names as its twin.
	twins map[string]bool
}

// NewSubjects indexes the manifest.
func NewSubjects(m estate.Manifest) Subjects {
	s := Subjects{Manifest: m, twins: map[string]bool{}}
	for _, sub := range m.Subjects {
		if sub.Twin != "" {
			s.twins[sub.Twin] = true
		}
	}
	return s
}

func (s Subjects) about(target, owner string) []estate.Subject {
	if owner != "" {
		if subs := s.Manifest.ByAsset(owner); len(subs) > 0 {
			return subs
		}
	}
	if target != "" {
		return s.Manifest.ByAsset(target)
	}
	return nil
}

// CheckKnownness runs K1, K2 and K3 over one response. target is the asset
// the call was about ("" for a list); a value inside an object naming a
// subject's asset is about that subject.
//
// evaluated are the check ids that applied to some value (a degraded
// subject's zero, a floor subject's count, a clean twin's flag), so a report
// can tell a check that held from one that never ran.
func CheckKnownness(surface, target string, doc any, classes map[string]Class, subjects Subjects) (out []Violation, evaluated []string) {
	paths := make([]string, 0, len(classes))
	for p := range classes {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, path := range paths {
		c := classes[path]
		if c.Class == ClassExempt {
			continue
		}
		_, leaf := splitLeaf(path)
		for _, m := range Resolve(doc, path) {
			for _, sub := range subjects.about(target, m.owner) {
				v := Violation{Surface: surface, Path: m.Path, Subject: sub.ID}
				companion, present := any(nil), false
				if c.Class == ClassFlagged {
					companion, present = Companion(doc, c.Companion, m)
				}
				measured := c.Class == ClassExact || SaysMeasured(c.Mode, companion, present)
				degraded := slices.Contains(sub.UnknownFields, leaf) || (c.Class == ClassFlagged && sub.IsDegraded(c.Dimension))
				id := func(check string) string { return check + ":" + surface + " " + path }
				if degraded && IsZero(m.Value) {
					evaluated = append(evaluated, id("K1"))
					if measured {
						v.Check = "K1"
						v.Detail = fmt.Sprintf("%v on a subject whose %s is not measured reads as measured (%s)", m.Value, c.Dimension, describe(c, companion, present))
					}
				}
				if v.Check == "" && c.Dimension != "" && sub.IsLowerBound(c.Dimension) && positive(m.Value) {
					evaluated = append(evaluated, id("K2"))
					if c.Class != ClassFlagged || c.Mode != ModeLowerBound || measured {
						v.Check = "K2"
						v.Detail = fmt.Sprintf("%v on a subject whose %s count is a floor does not say lower bound (%s)", m.Value, c.Dimension, describe(c, companion, present))
					}
				}
				if v.Check == "" && c.Class == ClassFlagged && sub.Clean() && subjects.twins[sub.ID] {
					evaluated = append(evaluated, id("K3"))
					if !measured {
						v.Check = "K3"
						v.Detail = fmt.Sprintf("a clean twin's companion %s reads not measured (%v)", c.Companion, companion)
					}
				}
				if v.Check == "" {
					continue
				}
				v.ID = id(v.Check)
				out = append(out, v)
			}
		}
	}
	return out, evaluated
}

func describe(c Class, companion any, present bool) string {
	if c.Class != ClassFlagged {
		return "classified " + c.Class + ", no companion"
	}
	if !present {
		return "companion " + c.Companion + " absent"
	}
	return fmt.Sprintf("companion %s = %v", c.Companion, companion)
}
