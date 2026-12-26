package correctness

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	known  = func(v any) Observation { return Observation{Known: true, Value: v} }
	floor  = func(v any) Observation { return Observation{Known: true, Floor: true, Value: v} }
	absent = Observation{Absent: true}
)

func TestEvaluate(t *testing.T) {
	readFailed := errors.New("clickhouse: timeout")
	for _, tc := range []struct {
		name     string
		obs      Observation
		readErr  error
		pred     string
		expected any
		want     string
	}{
		{"equals string", known("internet"), nil, PredEquals, "internet", ResultPass},
		{"equals string differs", known("internal"), nil, PredEquals, "internet", ResultFail},
		{"equals number by value", known(float64(3)), nil, PredEquals, 3, ResultPass},
		{"equals bool", known(false), nil, PredEquals, false, ResultPass},
		{"equals type mismatch is unknown", known("3"), nil, PredEquals, float64(3), ResultUnknown},
		{"not_equals type mismatch is unknown", known("0"), nil, PredNotEquals, float64(0), ResultUnknown},
		{"not_equals on an object is unknown", known(map[string]any{"a": "b"}), nil, PredNotEquals, "x", ResultUnknown},
		{"not_equals on a list is unknown", known([]any{"a"}), nil, PredNotEquals, "b", ResultUnknown},
		{"equals on a list is unknown", known([]any{"a"}), nil, PredEquals, "a", ResultUnknown},
		{"equals on a floor is unknown", floor(float64(3)), nil, PredEquals, float64(3), ResultUnknown},
		{"not_equals on a floor is unknown", floor(float64(3)), nil, PredNotEquals, float64(0), ResultUnknown},
		{"at_least on a floor that reaches it passes", floor(float64(5)), nil, PredAtLeast, float64(5), ResultPass},
		{"at_least on a floor below it is unknown", floor(float64(4)), nil, PredAtLeast, float64(5), ResultUnknown},
		{"is_unknown on an absent field is unknown", absent, nil, PredIsUnknown, nil, ResultUnknown},
		{"equals on an absent field is unknown", absent, nil, PredEquals, "x", ResultUnknown},
		{"not_equals on an absent field is unknown", absent, nil, PredNotEquals, "x", ResultUnknown},
		{"not_equals passes", known(float64(4)), nil, PredNotEquals, float64(0), ResultPass},
		{"not_equals fails", known(float64(0)), nil, PredNotEquals, float64(0), ResultFail},
		{"at_least passes", known(float64(5)), nil, PredAtLeast, float64(5), ResultPass},
		{"at_least fails", known(float64(4)), nil, PredAtLeast, float64(5), ResultFail},
		{"at_least on a string is unknown", known("five"), nil, PredAtLeast, float64(5), ResultUnknown},
		{"contains substring", known("arn:aws:elb:lb-1"), nil, PredContains, "lb-1", ResultPass},
		{"contains substring absent", known("arn:aws:elb:lb-1"), nil, PredContains, "lb-2", ResultFail},
		{"contains list element", known([]any{"a", float64(2)}), nil, PredContains, float64(2), ResultPass},
		{"contains list element absent", known([]any{"a"}), nil, PredContains, "b", ResultFail},
		{"contains on a bool is unknown", known(true), nil, PredContains, "t", ResultUnknown},
		{"is_unknown passes on not measured", Observation{}, nil, PredIsUnknown, nil, ResultPass},
		{"is_unknown fails on a value", known(float64(0)), nil, PredIsUnknown, nil, ResultFail},

		// Unknown is never a pass.
		{"read failure is unknown for equals", known("internet"), readFailed, PredEquals, "internet", ResultUnknown},
		{"read failure is unknown for not_equals", Observation{}, readFailed, PredNotEquals, float64(0), ResultUnknown},
		{"read failure is unknown for is_unknown", Observation{}, readFailed, PredIsUnknown, nil, ResultUnknown},
		{"read failure is unknown for at_least", Observation{}, readFailed, PredAtLeast, float64(0), ResultUnknown},
		{"read failure is unknown for contains", Observation{}, readFailed, PredContains, "x", ResultUnknown},
		{"not measured is unknown for equals", Observation{}, nil, PredEquals, float64(0), ResultUnknown},
		{"not measured is unknown for not_equals", Observation{}, nil, PredNotEquals, float64(0), ResultUnknown},
		{"not measured is unknown for at_least", Observation{}, nil, PredAtLeast, float64(0), ResultUnknown},
		{"not measured is unknown for contains", Observation{}, nil, PredContains, "x", ResultUnknown},
		{"an unknown predicate is unknown", known("x"), nil, "matches", "x", ResultUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, detail := Evaluate(tc.obs, tc.readErr, tc.pred, tc.expected)
			assert.Equal(t, tc.want, got)
			if got != ResultPass {
				assert.NotEmpty(t, detail, "a result that is not a pass says why")
			}
		})
	}
}

// An absent field (a mistyped or renamed path, an omitted zero value) is no
// observation: every predicate, is_unknown included, is unknown on it.
func TestEvaluate_AbsentIsNeverAPass(t *testing.T) {
	for _, pred := range Predicates {
		for _, expected := range []any{nil, "", float64(0), false} {
			got, _ := Evaluate(absent, nil, pred, expected)
			require.Equalf(t, ResultUnknown, got, "%s %v on an absent field", pred, expected)
		}
	}
	assert.True(t, Lookup(map[string]any{"titel": "x"}, "title").Absent, "a key the read does not carry is absent")
	assert.False(t, Lookup(map[string]any{"title": nil}, "title").Absent, "a null the probe emitted is not measured, not absent")
}

// equals and not_equals judge only a scalar of the expected JSON type: on an
// object, a list or another type they are unknown, never a pass.
func TestEvaluate_EqualityNeedsAScalarOfTheExpectedType(t *testing.T) {
	for _, pred := range []string{PredEquals, PredNotEquals} {
		for _, tc := range []struct {
			observed, expected any
		}{
			{map[string]any{"a": "b"}, "b"}, {[]any{"b"}, "b"}, {"0", float64(0)}, {float64(0), "0"}, {true, "true"}, {"true", true},
		} {
			got, _ := Evaluate(known(tc.observed), nil, pred, tc.expected)
			require.Equalf(t, ResultUnknown, got, "%s %v against %v", pred, tc.observed, tc.expected)
		}
	}
}

// A count that is a lower bound can only prove at_least: equals and
// not_equals are unknown on it, and at_least below the minimum is unknown.
func TestEvaluate_AFloorOnlyProvesAtLeast(t *testing.T) {
	for _, pred := range []string{PredEquals, PredNotEquals} {
		for _, expected := range []any{float64(0), float64(3), float64(9)} {
			got, _ := Evaluate(floor(float64(3)), nil, pred, expected)
			require.Equalf(t, ResultUnknown, got, "%s %v on a floor of 3", pred, expected)
		}
	}
	got, _ := Evaluate(floor(float64(3)), nil, PredAtLeast, float64(3))
	require.Equal(t, ResultPass, got)
	got, _ = Evaluate(floor(float64(3)), nil, PredAtLeast, float64(4))
	require.Equal(t, ResultUnknown, got, "a floor below the minimum does not show the count is below it")
	assert.True(t, Lookup(map[string]any{"n": float64(3), "n_lower_bound": true}, "n").Floor)
	assert.True(t, Lookup(map[string]any{"n": float64(3), "n_truncated": true}, "n").Floor)
}

// The finding context marks its floors in its own shapes. A walk that reached
// nothing but is only a floor must not pass "blast.count equals 0".
func TestLookup_FindingContextFloors(t *testing.T) {
	doc := map[string]any{
		"blast": map[string]any{"count": float64(0), "known": true, "lower_bound": true, "lower_bound_reason": "grants not modelled"},
		"cut":   map[string]any{"count": float64(80), "known": true, "lower_bound": false, "truncated": true},
		"exact": map[string]any{"count": float64(2), "known": true, "lower_bound": false, "truncated": false},
		"reasoning": map[string]any{
			"blast_radius": float64(4), "blast_radius_known": true, "blast_radius_lower_bound_reason": "an identity's reach is a floor",
		},
		"impact": map[string]any{"dependents": float64(1), "dependents_known": true, "dependents_lower_bound": true},
	}
	for _, path := range []string{"blast.count", "cut.count", "reasoning.blast_radius", "impact.dependents"} {
		obs := Lookup(doc, path)
		require.Truef(t, obs.Known && obs.Floor, "%s is a floor", path)
		got, _ := Evaluate(obs, nil, PredEquals, obs.Value)
		require.Equalf(t, ResultUnknown, got, "%s equals on a floor", path)
	}
	require.False(t, Lookup(doc, "exact.count").Floor)
	require.False(t, Lookup(doc, "blast.known").Floor, "the enclosing flags bound counts, not every field")
	got, _ := Evaluate(Lookup(doc, "blast.known"), nil, PredEquals, true)
	require.Equal(t, ResultPass, got)
}

// Every predicate, on every degraded input, is something other than a pass:
// the zero Observation and a read failure are never read as clean.
func TestEvaluate_UnknownIsNeverAPass(t *testing.T) {
	for _, pred := range Predicates {
		for _, expected := range []any{nil, "", float64(0), false} {
			got, _ := Evaluate(Observation{}, errors.New("read failed"), pred, expected)
			require.Equalf(t, ResultUnknown, got, "%s %v on a failed read", pred, expected)
			if pred == PredIsUnknown {
				continue
			}
			got, _ = Evaluate(Observation{}, nil, pred, expected)
			require.Equalf(t, ResultUnknown, got, "%s %v on a value Vulngraph marks not measured", pred, expected)
		}
	}
}

func TestLookup(t *testing.T) {
	doc := map[string]any{
		"blast_radius":       float64(0),
		"blast_radius_known": false,
		"dependents":         float64(3),
		"dependents_known":   true,
		"internet_reachable": nil,
		"exposure":           map[string]any{"internet_facing": true, "tier": "internet"},
		"unread":             map[string]any{"known": false, "value": float64(0)},
		"list":               []any{"a"},
		"count":              float64(7),
		"count_lower_bound":  true,
		"reach":              float64(2),
		"reach_truncated":    true,
		"exact":              float64(1),
		"exact_lower_bound":  false,
	}
	for _, tc := range []struct {
		path string
		want Observation
	}{
		{"dependents", known(float64(3))},
		{"blast_radius", Observation{}},
		{"blast_radius_known", known(false)},
		{"internet_reachable", Observation{}},
		{"missing", absent},
		{"exposure.internet_facing", known(true)},
		{"exposure.tier", known("internet")},
		{"exposure.missing", absent},
		{"unread.value", Observation{}},
		{"list.0", absent},
		{"dependents.deeper", absent},
		{"count", floor(float64(7))},
		{"reach", floor(float64(2))},
		{"exact", known(float64(1))},
	} {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, tc.want, Lookup(doc, tc.path))
		})
	}
}

func TestCheckExpected(t *testing.T) {
	for _, tc := range []struct {
		pred     string
		expected any
		ok       bool
	}{
		{PredIsUnknown, nil, true},
		{PredIsUnknown, "unknown", false},
		{PredAtLeast, float64(1), true},
		{PredAtLeast, "1", false},
		{PredEquals, "x", true},
		{PredEquals, true, true},
		{PredEquals, float64(2), true},
		{PredEquals, nil, false},
		{PredEquals, map[string]any{"a": "b"}, false},
		{PredNotEquals, []any{"a"}, false},
		{PredContains, "x", true},
		{PredContains, strings.Repeat("x", MaxExpectedValueBytes), false},
		{"regex", "x", false},
	} {
		err := CheckExpected(tc.pred, tc.expected)
		if tc.ok {
			assert.NoErrorf(t, err, "%s %v", tc.pred, tc.expected)
		} else {
			assert.ErrorIsf(t, err, ErrInvalid, "%s %v", tc.pred, tc.expected)
		}
	}
}

func TestObservedText(t *testing.T) {
	assert.Equal(t, "", observedText(known("x"), errors.New("failed")))
	assert.Equal(t, "unknown", observedText(Observation{}, nil))
	assert.Equal(t, `"internet"`, observedText(known("internet"), nil))
	long := observedText(known(strings.Repeat("é", MaxObservedBytes)), nil)
	assert.True(t, strings.HasSuffix(long, "…"))
	assert.LessOrEqual(t, len(long), MaxObservedBytes+len("…"))
	assert.True(t, strings.ToValidUTF8(long, "") == long, "a cut observation stays valid UTF-8")
}
