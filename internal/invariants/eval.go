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
// and an omitted unknown_reason on a clean twin passes K3. The exception is
// nonempty_means_known and companions explicitly marked absent-unknown.
func (c Class) SaysMeasured(v any, present bool) bool {
	if !present {
		return !c.CompanionAbsentUnknown && c.Mode != ModeNonemptyMeansKnown
	}
	switch c.Mode {
	case ModeKnown, ModeComplete:
		b, _ := v.(bool)
		return b
	case ModeLowerBound, ModeInvertedBool:
		b, _ := v.(bool)
		return !b
	case ModeUnknownReason:
		s, _ := v.(string)
		return s == ""
	case ModeEnumKnown:
		s, _ := v.(string)
		return slices.Contains(c.KnownValues, s)
	case ModeNonemptyMeansKnown:
		s, _ := v.(string)
		return s != ""
	case ModeCountZeroMeansKnown:
		n, ok := v.(float64)
		return ok && n == 0
	}
	return true
}

// SaysFloor reports whether a floor companion says the value is a floor. An
// absent one does not, so a floor subject's count left without it fails K2.
func (c Class) SaysFloor(v any, present bool) bool {
	if !present {
		return false
	}
	b, _ := v.(bool)
	if c.FloorMode == ModeComplete {
		return !b
	}
	return b
}

// IsZero is 0 or [] (or an empty object, a map of counts with none). A null
// is zero too: a consumer reading it as "none" is the bug K1 looks for. A
// class whose null means "not measured" says so with null_is_unknown, and
// the checks read that null as an honest unknown before they ask IsZero.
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

// reading is what a class's companions say about one value.
type reading struct {
	measured bool // the value reads as a measurement
	floor    bool // a companion says the value is a floor
	detail   string
}

func (c Class) read(doc any, m Match) reading {
	if c.NullIsUnknown && m.Value == nil {
		return reading{detail: "null, which this class reads as not measured"}
	}
	if c.Class != ClassFlagged {
		return reading{measured: true, detail: "classified " + c.Class + ", no companion"}
	}
	v, present := Companion(doc, c.Companion, m)
	r := reading{measured: c.SaysMeasured(v, present)}
	if c.Mode == ModeLowerBound {
		r.floor = !r.measured
	}
	if present {
		r.detail = fmt.Sprintf("companion %s = %v", c.Companion, v)
	} else {
		r.detail = "companion " + c.Companion + " absent"
	}
	if c.Floor != "" {
		fv, fpresent := Companion(doc, c.Floor, m)
		r.floor = c.SaysFloor(fv, fpresent)
		if fpresent {
			r.detail += fmt.Sprintf(", floor %s = %v", c.Floor, fv)
		} else {
			r.detail += ", floor " + c.Floor + " absent"
		}
	}
	return r
}

// checksTwin: the class has something a clean twin can read wrong.
func (c Class) checksTwin() bool { return c.Class == ClassFlagged || c.NullIsUnknown }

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
	// twins maps a clean subject to the subjects it is a twin of.
	twins map[string][]estate.Subject
}

// NewSubjects indexes the manifest.
func NewSubjects(m estate.Manifest) Subjects {
	s := Subjects{Manifest: m, twins: map[string][]estate.Subject{}}
	for _, sub := range m.Subjects {
		if sub.Twin != "" {
			s.twins[sub.Twin] = append(s.twins[sub.Twin], sub)
		}
	}
	return s
}

// A twin is clean only for the particular evidence the other subject names.
// Unrelated inputs, such as a disabled KEV feed or disk scan, may still be
// unknown on that same asset.
func (s Subjects) checksTwin(id, leaf, dimension string) bool {
	for _, sub := range s.twins[id] {
		if slices.Contains(sub.UnknownFields, leaf) || (dimension != "" && sub.IsLowerBound(dimension)) {
			return true
		}
	}
	return false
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
				r := c.read(doc, m)
				degraded := slices.Contains(sub.UnknownFields, leaf) || (c.Class == ClassFlagged && sub.IsDegraded(c.Dimension))
				id := func(check string) string { return check + ":" + surface + " " + path }
				if degraded && IsZero(m.Value) {
					evaluated = append(evaluated, id("K1"))
					if r.measured && !r.floor {
						v.Check = "K1"
						v.Detail = fmt.Sprintf("%v on a subject whose %s is not measured reads as measured (%s)", m.Value, c.Dimension, r.detail)
					}
				}
				if v.Check == "" && c.Dimension != "" && sub.IsLowerBound(c.Dimension) && positive(m.Value) {
					evaluated = append(evaluated, id("K2"))
					if !r.floor {
						v.Check = "K2"
						v.Detail = fmt.Sprintf("%v on a subject whose %s count is a floor does not say lower bound (%s)", m.Value, c.Dimension, r.detail)
					}
				}
				if v.Check == "" && c.checksTwin() && sub.Clean() && subjects.checksTwin(sub.ID, leaf, c.Dimension) {
					evaluated = append(evaluated, id("K3"))
					if !r.measured || r.floor {
						v.Check = "K3"
						v.Detail = "a clean twin's value reads not measured or a floor (" + r.detail + ")"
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
