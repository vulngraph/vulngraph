package correctness

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Observation is what a probe read for one field. Three outcomes are kept
// apart:
//   - Known: a value Vulngraph reports.
//   - not measured (Known and Absent both false): Vulngraph itself says it does
//     not know, by a sibling "<field>_known": false, an enclosing "known":
//     false, or a null the probe emitted (the exposure tier unknown). Only
//     is_unknown passes on it.
//   - Absent: the path names nothing in what the probe read (a typo, a renamed
//     key, an omitted zero value). That is no observation at all, and no
//     predicate passes on it, is_unknown included.
//
// Floor marks a Known count that is only a lower bound (isFloor).
type Observation struct {
	Known  bool
	Absent bool
	Floor  bool
	Value  any
}

// Lookup reads a dotted field path from a probe's document.
func Lookup(doc map[string]any, path string) Observation {
	parts := strings.Split(path, ".")
	cur := doc
	for i, p := range parts {
		if known, ok := cur["known"].(bool); ok && !known {
			return Observation{}
		}
		if known, ok := cur[p+"_known"].(bool); ok && !known {
			return Observation{}
		}
		v, ok := cur[p]
		if !ok {
			return Observation{Absent: true}
		}
		if v == nil {
			return Observation{}
		}
		if i == len(parts)-1 {
			return Observation{Known: true, Floor: isFloor(cur, p, v), Value: v}
		}
		next, ok := v.(map[string]any)
		if !ok {
			return Observation{Absent: true}
		}
		cur = next
	}
	return Observation{Absent: true}
}

// isFloor reports whether field p of obj, holding v, is only a lower bound.
// The documents spell it three ways: a sibling "<p>_lower_bound" or
// "<p>_truncated" that is true (impact.dependents_lower_bound), a sibling
// "<p>_lower_bound_reason" that is set (reasoning.blast_radius), and, for a
// number, the enclosing object's own "lower_bound" or "truncated" (blast.count
// beside blast.lower_bound).
func isFloor(obj map[string]any, p string, v any) bool {
	if obj[p+"_lower_bound"] == true || obj[p+"_truncated"] == true {
		return true
	}
	if reason, _ := obj[p+"_lower_bound_reason"].(string); reason != "" {
		return true
	}
	_, isNumber := number(v)
	return isNumber && (obj["lower_bound"] == true || obj["truncated"] == true)
}

// Evaluate compares an observation with a truth case's expected value.
// Unknown is never a pass:
//   - a read that failed, or a field that is absent, is unknown for every
//     predicate, is_unknown included;
//   - a field Vulngraph marks not measured passes is_unknown and is unknown for
//     every other predicate;
//   - equals and not_equals are unknown on a floor, a list, an object or a value
//     of another JSON type than expected; at_least on a floor passes only when
//     the floor already reaches the minimum.
func Evaluate(obs Observation, readErr error, predicate string, expected any) (result, detail string) {
	if readErr != nil {
		return ResultUnknown, readDetail(readErr)
	}
	if obs.Absent {
		return ResultUnknown, "the field is absent from what the probe read, so nothing was observed"
	}
	if predicate == PredIsUnknown {
		if !obs.Known {
			return ResultPass, ""
		}
		return ResultFail, "Vulngraph now reports a value where unknown was expected"
	}
	if !obs.Known {
		return ResultUnknown, "Vulngraph reports this field as not measured"
	}
	switch predicate {
	case PredEquals, PredNotEquals:
		if obs.Floor {
			return ResultUnknown, "the observed count is a lower bound, so only at_least can be judged"
		}
		if !sameType(obs.Value, expected) {
			return ResultUnknown, "the observed value is not a scalar of the expected type"
		}
		equal := sameValue(obs.Value, expected)
		switch {
		case predicate == PredEquals && equal, predicate == PredNotEquals && !equal:
			return ResultPass, ""
		case predicate == PredEquals:
			return ResultFail, "the observed value differs from the expected one"
		}
		return ResultFail, "the observed value is the one it must not be"
	case PredAtLeast:
		got, ok := number(obs.Value)
		want, wantOK := number(expected)
		switch {
		case !ok || !wantOK:
			return ResultUnknown, "at_least needs a number, and the observed value is not one"
		case got >= want:
			return ResultPass, ""
		case obs.Floor:
			return ResultUnknown, "the observed count is a lower bound below the minimum, so the true count may still reach it"
		}
		return ResultFail, "the observed value is below the expected minimum"
	case PredContains:
		return contains(obs.Value, expected)
	}
	return ResultUnknown, fmt.Sprintf("unknown predicate %q", predicate)
}

func contains(v, expected any) (result, detail string) {
	switch got := v.(type) {
	case string:
		want, ok := expected.(string)
		if !ok {
			return ResultUnknown, "contains on a string needs a string"
		}
		if strings.Contains(got, want) {
			return ResultPass, ""
		}
		return ResultFail, "the observed text does not contain the expected text"
	case []any:
		for _, e := range got {
			if sameValue(e, expected) {
				return ResultPass, ""
			}
		}
		return ResultFail, "the observed list does not contain the expected value"
	}
	return ResultUnknown, "contains needs a string or a list, and the observed value is neither"
}

// sameType reports whether a and b are JSON scalars of one type: both
// numbers, both strings or both booleans.
func sameType(a, b any) bool {
	if _, ok := number(a); ok {
		_, ok := number(b)
		return ok
	}
	switch a.(type) {
	case string:
		_, ok := b.(string)
		return ok
	case bool:
		_, ok := b.(bool)
		return ok
	}
	return false
}

// sameValue compares two JSON scalars; numbers compare by value, so 3 and 3.0
// are equal.
func sameValue(a, b any) bool {
	if x, ok := number(a); ok {
		y, ok := number(b)
		return ok && x == y
	}
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	}
	return false
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// CheckExpected says whether expected fits the predicate: is_unknown takes no
// value, at_least a number, contains a string or a scalar list element, and
// equals and not_equals a string, number or boolean.
func CheckExpected(predicate string, expected any) error {
	switch predicate {
	case PredIsUnknown:
		if expected != nil {
			return fmt.Errorf("%w: is_unknown takes no expected value", ErrInvalid)
		}
		return nil
	case PredAtLeast:
		if _, ok := number(expected); !ok {
			return fmt.Errorf("%w: at_least needs a number", ErrInvalid)
		}
		return nil
	case PredEquals, PredNotEquals, PredContains:
		switch expected.(type) {
		case string, bool, float64, int, int64:
			b, _ := json.Marshal(expected)
			if len(b) > MaxExpectedValueBytes {
				return fmt.Errorf("%w: expected is longer than %d bytes", ErrInvalid, MaxExpectedValueBytes)
			}
			return nil
		}
		return fmt.Errorf("%w: %s needs a string, number or boolean", ErrInvalid, predicate)
	}
	return fmt.Errorf("%w: predicate must be one of %s", ErrInvalid, strings.Join(Predicates, ", "))
}

// observedText renders an observation for storage: "" when the read failed,
// "absent" when the field is not there, "unknown" when Vulngraph marks it not
// measured, else bounded JSON.
func observedText(obs Observation, readErr error) string {
	switch {
	case readErr != nil:
		return ""
	case obs.Absent:
		return "absent"
	case !obs.Known:
		return "unknown"
	}
	b, err := json.Marshal(obs.Value)
	if err != nil {
		return ""
	}
	if len(b) > MaxObservedBytes {
		// Cut on a rune boundary: Postgres text refuses invalid UTF-8.
		return strings.ToValidUTF8(string(b[:MaxObservedBytes]), "") + "…"
	}
	return string(b)
}
