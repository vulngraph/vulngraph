package correctness

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var known = func(v any) Observation { return Observation{Known: true, Value: v} }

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
		{"equals type mismatch fails", known("3"), nil, PredEquals, float64(3), ResultFail},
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
	}
	for _, tc := range []struct {
		path string
		want Observation
	}{
		{"dependents", known(float64(3))},
		{"blast_radius", Observation{}},
		{"blast_radius_known", known(false)},
		{"internet_reachable", Observation{}},
		{"missing", Observation{}},
		{"exposure.internet_facing", known(true)},
		{"exposure.tier", known("internet")},
		{"exposure.missing", Observation{}},
		{"unread.value", Observation{}},
		{"list.0", Observation{}},
		{"dependents.deeper", Observation{}},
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
