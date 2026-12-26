package correctness

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Observation is what a probe read for one field. Known false means Vulngraph
// itself reports the value as not measured (absent, null, a sibling
// "<field>_known": false, an enclosing "known": false, or the exposure tier
// "unknown"): an answer, but the answer "unknown".
type Observation struct {
	Known bool
	Value any
}

// Lookup reads a dotted field path from a probe's document. A path that is
// absent, null, or marked not measured by its "_known" sibling or an enclosing
// "known": false is unknown, never a zero value.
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
		if !ok || v == nil {
			return Observation{}
		}
		if i == len(parts)-1 {
			return Observation{Known: true, Value: v}
		}
		next, ok := v.(map[string]any)
		if !ok {
			return Observation{}
		}
		cur = next
	}
	return Observation{}
}

// Evaluate compares an observation with a truth case's expected value. readErr
// is the probe's read failure: a read that failed measured nothing, so the
// result is unknown whatever the predicate, is_unknown included. An
// observation Vulngraph marks not measured passes is_unknown and is unknown
// for every other predicate: never a pass, and never a fail either.
func Evaluate(obs Observation, readErr error, predicate string, expected any) (result, detail string) {
	if readErr != nil {
		return ResultUnknown, readDetail(readErr)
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
	case PredEquals:
		if sameValue(obs.Value, expected) {
			return ResultPass, ""
		}
		return ResultFail, "the observed value differs from the expected one"
	case PredNotEquals:
		if !sameValue(obs.Value, expected) {
			return ResultPass, ""
		}
		return ResultFail, "the observed value is the one it must not be"
	case PredAtLeast:
		got, ok := number(obs.Value)
		want, wantOK := number(expected)
		if !ok || !wantOK {
			return ResultUnknown, "at_least needs a number, and the observed value is not one"
		}
		if got >= want {
			return ResultPass, ""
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
// "unknown" when Vulngraph marks it not measured, else bounded JSON.
func observedText(obs Observation, readErr error) string {
	if readErr != nil {
		return ""
	}
	if !obs.Known {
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
