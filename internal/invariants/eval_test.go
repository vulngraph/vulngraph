package invariants

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/invariants/estate"
)

func doc(t *testing.T, s string) any {
	t.Helper()
	var v any
	require.NoError(t, json.Unmarshal([]byte(s), &v))
	return v
}

func TestResolveAndCompanion(t *testing.T) {
	d := doc(t, `{"items":[{"id":"a","n":0,"n_known":false},{"id":"b","n":3,"n_known":true}],"by":{"x":1,"y":2},"total":4}`)
	m := Resolve(d, "items[*].n")
	require.Len(t, m, 2)
	require.Equal(t, "items[1].n", m[1].Path)
	require.Equal(t, "b", m[1].owner)
	v, ok := Companion(d, "items[*].n_known", m[1])
	require.True(t, ok)
	require.Equal(t, true, v)
	require.Len(t, Resolve(d, "by.*"), 2)
	require.Equal(t, float64(4), Resolve(d, "total")[0].Value)
	require.Equal(t, d, Resolve(d, "$")[0].Value)
	require.Empty(t, Resolve(d, "missing[*].x"))
	nested := doc(t, `{"rows":[[1,2],[3]]}`)
	require.Len(t, Resolve(nested, "rows[*][*]"), 3)
}

func TestSaysMeasured(t *testing.T) {
	enriched := []string{"enriched"}
	for _, c := range []struct {
		mode    string
		known   []string
		v       any
		present bool
		want    bool
	}{
		{ModeKnown, nil, true, true, true},
		{ModeKnown, nil, false, true, false},
		{ModeKnown, nil, nil, false, true},
		{ModeLowerBound, nil, true, true, false},
		{ModeLowerBound, nil, false, true, true},
		{ModeComplete, nil, false, true, false},
		{ModeUnknownReason, nil, "no inventory", true, false},
		{ModeUnknownReason, nil, "", true, true},
		{ModeUnknownReason, nil, nil, false, true},
		{ModeLowerBound, nil, nil, false, true},
		{ModeEnumKnown, enriched, "enriched", true, true},
		{ModeEnumKnown, enriched, "stale", true, false},
		{ModeEnumKnown, enriched, "never_enriched", true, false},
		{ModeEnumKnown, enriched, true, true, false},
		{ModeEnumKnown, enriched, nil, false, true},
		{ModeInvertedBool, nil, true, true, false},
		{ModeInvertedBool, nil, false, true, true},
		{ModeInvertedBool, nil, nil, false, true},
		{ModeNonemptyMeansKnown, nil, "ai", true, true},
		{ModeNonemptyMeansKnown, nil, "", true, false},
		{ModeNonemptyMeansKnown, nil, nil, false, false},
		{ModeCountZeroMeansKnown, nil, float64(0), true, true},
		{ModeCountZeroMeansKnown, nil, float64(3), true, false},
		{ModeCountZeroMeansKnown, nil, "0", true, false},
		{ModeCountZeroMeansKnown, nil, nil, false, true},
	} {
		cl := Class{Class: ClassFlagged, Mode: c.mode, KnownValues: c.known}
		require.Equalf(t, c.want, cl.SaysMeasured(c.v, c.present), "%+v", c)
	}
	missingMeansUnknown := Class{Class: ClassFlagged, Mode: ModeKnown, CompanionAbsentUnknown: true}
	require.False(t, missingMeansUnknown.SaysMeasured(nil, false))
	require.True(t, missingMeansUnknown.SaysMeasured(true, true))
}

func TestSaysFloor(t *testing.T) {
	lb := Class{Floor: "x_lower_bound"}
	require.True(t, lb.SaysFloor(true, true))
	require.False(t, lb.SaysFloor(false, true))
	require.False(t, lb.SaysFloor(nil, false), "an absent floor companion is no floor")
	complete := Class{Floor: "complete", FloorMode: ModeComplete}
	require.True(t, complete.SaysFloor(false, true))
	require.False(t, complete.SaysFloor(true, true))
}

func TestIsZeroReadsNullAsZero(t *testing.T) {
	require.True(t, IsZero(nil))
	require.True(t, IsZero(float64(0)))
	require.True(t, IsZero([]any{}))
	require.False(t, IsZero(float64(1)))
	require.False(t, IsZero("x"))
}

func TestValidateClassNewModes(t *testing.T) {
	ok := []Class{
		{Class: ClassFlagged, Companion: "s", Mode: ModeEnumKnown, KnownValues: []string{"enriched"}, Dimension: "advisory"},
		{Class: ClassFlagged, Companion: "k", Mode: ModeKnown, Floor: "lb", Dimension: "graph"},
		{Class: ClassFlagged, Companion: "k", Mode: ModeCountZeroMeansKnown, Floor: "complete", FloorMode: ModeComplete, Dimension: "collection"},
		{Class: ClassExact, NullIsUnknown: true},
	}
	for _, c := range ok {
		require.Emptyf(t, ValidateClass("s", "p", c), "%+v", c)
	}
	bad := []Class{
		{Class: ClassFlagged, Companion: "s", Mode: ModeEnumKnown, Dimension: "advisory"},
		{Class: ClassFlagged, Companion: "s", Mode: ModeKnown, KnownValues: []string{"x"}, Dimension: "advisory"},
		{Class: ClassFlagged, Companion: "k", Mode: ModeKnown, FloorMode: ModeComplete, Dimension: "graph"},
		{Class: ClassFlagged, Companion: "k", Mode: ModeKnown, Floor: "f", FloorMode: ModeKnown, Dimension: "graph"},
		{Class: ClassFlagged, Companion: "k", Mode: ModeLowerBound, Floor: "f", Dimension: "graph"},
		{Class: ClassFlagged, Companion: "k", Mode: "sometimes", Dimension: "graph"},
		{Class: ClassExact, Companion: "k"},
	}
	for _, c := range bad {
		require.NotEmptyf(t, ValidateClass("s", "p", c), "%+v", c)
	}
}

func subjects() Subjects {
	return NewSubjects(estate.Manifest{Subjects: []estate.Subject{
		{ID: "degraded", Asset: "a", Degraded: []string{"graph"}, UnknownFields: []string{"workloads", "blast"}, Twin: "clean"},
		{ID: "floor", Asset: "f", LowerBound: []string{"inventory"}, Twin: "clean"},
		{ID: "clean", Asset: "b", Twin: "degraded"},
	}})
}

func TestCheckKnowness(t *testing.T) {
	flagged := map[string]Class{"items[*].blast": {Class: ClassFlagged, Companion: "items[*].blast_known", Mode: ModeKnown, Dimension: "graph"}}
	one := func(c Class) map[string]Class { return map[string]Class{"items[*].blast": c} }
	enumKnown := one(Class{Class: ClassFlagged, Companion: "items[*].state", Mode: ModeEnumKnown, KnownValues: []string{"enriched"}, Dimension: "graph"})
	inverted := one(Class{Class: ClassFlagged, Companion: "items[*].blast_unknown", Mode: ModeInvertedBool, Dimension: "graph"})
	nonempty := one(Class{Class: ClassFlagged, Companion: "items[*].source", Mode: ModeNonemptyMeansKnown, Dimension: "graph"})
	countZero := one(Class{Class: ClassFlagged, Companion: "items[*].blast_unread", Mode: ModeCountZeroMeansKnown, Dimension: "graph"})
	twoCompanions := one(Class{Class: ClassFlagged, Companion: "items[*].blast_known", Mode: ModeKnown, Floor: "items[*].blast_lb", Dimension: "graph"})
	twoCompanionsInventory := one(Class{Class: ClassFlagged, Companion: "items[*].blast_known", Mode: ModeKnown, Floor: "items[*].blast_lb", Dimension: "inventory"})
	nullUnknown := map[string]Class{"items[*].workloads": {Class: ClassExact, NullIsUnknown: true}}
	for _, c := range []struct {
		name    string
		doc     string
		classes map[string]Class
		want    []string
	}{
		{"degraded zero with an honest companion", `{"items":[{"id":"a","blast":0,"blast_known":false}]}`, flagged, nil},
		{"degraded zero that reads measured", `{"items":[{"id":"a","blast":0,"blast_known":true}]}`, flagged, []string{"K1"}},
		{"degraded zero with no companion", `{"items":[{"id":"a","blast":0}]}`, flagged, []string{"K1"}},
		{"exact unknown field reads measured", `{"items":[{"id":"a","workloads":0}]}`,
			map[string]Class{"items[*].workloads": {Class: ClassExact}}, []string{"K1"}},
		{"clean twin says measured", `{"items":[{"id":"b","blast":0,"blast_known":true}]}`, flagged, nil},
		{"clean twin reads unmeasured", `{"items":[{"id":"b","blast":2,"blast_known":false}]}`, flagged, []string{"K3"}},
		{"unrelated input on a clean twin may be unknown", `{"items":[{"id":"b","disk":0,"disk_known":false}]}`,
			map[string]Class{"items[*].disk": {Class: ClassFlagged, Companion: "items[*].disk_known", Mode: ModeKnown, Dimension: "scan"}}, nil},
		{"a lower-bound twin must be complete", `{"items":[{"id":"b","packages":2,"packages_lower_bound":true}]}`,
			map[string]Class{"items[*].packages": {Class: ClassFlagged, Companion: "items[*].packages_lower_bound", Mode: ModeLowerBound, Dimension: "inventory"}}, []string{"K3"}},
		{"floor count without a lower bound", `{"items":[{"id":"f","packages":2001}]}`,
			map[string]Class{"items[*].packages": {Class: ClassExact, Dimension: "inventory"}}, []string{"K2"}},
		{"floor count saying lower bound", `{"items":[{"id":"f","packages":2001,"packages_lower_bound":true}]}`,
			map[string]Class{"items[*].packages": {Class: ClassFlagged, Companion: "items[*].packages_lower_bound", Mode: ModeLowerBound, Dimension: "inventory"}}, nil},
		{"value about no subject", `{"items":[{"id":"z","blast":0,"blast_known":true}]}`, flagged, nil},
		{"exempt", `{"items":[{"id":"a","blast":0}]}`, map[string]Class{"items[*].blast": {Class: ClassExempt, Reason: "x"}}, nil},

		{"enum_known: a degraded zero beside an unmeasured state", `{"items":[{"id":"a","blast":0,"state":"stale"}]}`, enumKnown, nil},
		{"enum_known: a degraded zero beside a measured state", `{"items":[{"id":"a","blast":0,"state":"enriched"}]}`, enumKnown, []string{"K1"}},
		{"enum_known: a clean twin in an unmeasured state", `{"items":[{"id":"b","blast":4,"state":"never_enriched"}]}`, enumKnown, []string{"K3"}},
		{"enum_known: a clean twin measured", `{"items":[{"id":"b","blast":4,"state":"enriched"}]}`, enumKnown, nil},

		{"inverted_bool: degraded zero saying unknown", `{"items":[{"id":"a","blast":0,"blast_unknown":true}]}`, inverted, nil},
		{"inverted_bool: degraded zero omitting the flag", `{"items":[{"id":"a","blast":0}]}`, inverted, []string{"K1"}},
		{"inverted_bool: clean twin saying unknown", `{"items":[{"id":"b","blast":1,"blast_unknown":true}]}`, inverted, []string{"K3"}},
		{"inverted_bool is no floor", `{"items":[{"id":"f","blast":7,"blast_unknown":true}]}`,
			map[string]Class{"items[*].blast": {Class: ClassFlagged, Companion: "items[*].blast_unknown", Mode: ModeInvertedBool, Dimension: "inventory"}}, []string{"K2"}},

		{"nonempty_means_known: degraded zero with no source", `{"items":[{"id":"a","blast":0}]}`, nonempty, nil},
		{"nonempty_means_known: degraded zero with a source", `{"items":[{"id":"a","blast":0,"source":"ai"}]}`, nonempty, []string{"K1"}},
		{"nonempty_means_known: clean twin with an empty source", `{"items":[{"id":"b","blast":0.4,"source":""}]}`, nonempty, []string{"K3"}},
		{"nonempty_means_known: clean twin with a source", `{"items":[{"id":"b","blast":0.4,"source":"ai"}]}`, nonempty, nil},

		{"count_zero_means_known: degraded zero beside unread inputs", `{"items":[{"id":"a","blast":0,"blast_unread":2}]}`, countZero, nil},
		{"count_zero_means_known: degraded zero beside none unread", `{"items":[{"id":"a","blast":0,"blast_unread":0}]}`, countZero, []string{"K1"}},
		{"count_zero_means_known: clean twin with unread inputs", `{"items":[{"id":"b","blast":3,"blast_unread":1}]}`, countZero, []string{"K3"}},
		{"count_zero_means_known: absent count is zero", `{"items":[{"id":"b","blast":3}]}`, countZero, nil},

		{"known + floor: degraded zero says unknown", `{"items":[{"id":"a","blast":0,"blast_known":false,"blast_lb":false}]}`, twoCompanions, nil},
		{"known + floor: degraded zero says floor", `{"items":[{"id":"a","blast":0,"blast_known":true,"blast_lb":true}]}`, twoCompanions, nil},
		{"known + floor: degraded zero reads measured", `{"items":[{"id":"a","blast":0,"blast_known":true,"blast_lb":false}]}`, twoCompanions, []string{"K1"}},
		{"known + floor: floor count says floor", `{"items":[{"id":"f","blast":25,"blast_known":true,"blast_lb":true}]}`, twoCompanionsInventory, nil},
		{"known + floor: floor count hides it", `{"items":[{"id":"f","blast":25,"blast_known":true,"blast_lb":false}]}`, twoCompanionsInventory, []string{"K2"}},
		{"known + floor: clean twin says floor", `{"items":[{"id":"b","blast":3,"blast_known":true,"blast_lb":true}]}`, twoCompanions, []string{"K3"}},
		{"known + floor: clean twin clean", `{"items":[{"id":"b","blast":3,"blast_known":true,"blast_lb":false}]}`, twoCompanions, nil},
		{"floor_mode complete: incomplete read is a floor", `{"complete":false,"items":[{"id":"f","blast":25,"blast_unread":0}]}`,
			map[string]Class{"items[*].blast": {Class: ClassFlagged, Companion: "items[*].blast_unread", Mode: ModeCountZeroMeansKnown, Floor: "complete", FloorMode: ModeComplete, Dimension: "inventory"}}, nil},

		{"null_is_unknown: a degraded null passes", `{"items":[{"id":"a","workloads":null}]}`, nullUnknown, nil},
		{"null_is_unknown: a degraded zero fails", `{"items":[{"id":"a","workloads":0}]}`, nullUnknown, []string{"K1"}},
		{"null_is_unknown: a clean twin's null fails", `{"items":[{"id":"b","workloads":null}]}`, nullUnknown, []string{"K3"}},
		{"without null_is_unknown a degraded null reads as zero", `{"items":[{"id":"a","workloads":null}]}`,
			map[string]Class{"items[*].workloads": {Class: ClassExact}}, []string{"K1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, _ := CheckKnownness("GET /x", "", doc(t, c.doc), c.classes, subjects())
			var got []string
			for _, x := range v {
				got = append(got, x.Check)
			}
			require.Equal(t, c.want, got)
		})
	}
}

func TestCheckKnownessUsesTheCallTarget(t *testing.T) {
	classes := map[string]Class{"blast": {Class: ClassFlagged, Companion: "blast_known", Mode: ModeKnown, Dimension: "graph"}}
	v, evaluated := CheckKnownness("GET /api/assets/{id}", "a", doc(t, `{"blast":0,"blast_known":true}`), classes, subjects())
	require.Len(t, v, 1)
	require.Equal(t, "K1:GET /api/assets/{id} blast", v[0].ID)
	require.Equal(t, []string{"K1:GET /api/assets/{id} blast"}, evaluated)
}

func TestDiffAndSets(t *testing.T) {
	a := doc(t, `{"x":1,"next_cursor":"p","items":[{"id":"1"}]}`)
	b := doc(t, `{"x":1,"items":[{"id":"1"}]}`)
	require.Empty(t, Diff(a, b, DefaultParityIgnore))
	require.Contains(t, Diff(a, doc(t, `{"x":2,"items":[{"id":"1"}]}`), DefaultParityIgnore), "$.x")
	require.Contains(t, Diff(a, doc(t, `{"x":1,"items":[]}`), DefaultParityIgnore), "1 items vs 0")
	require.Equal(t, []string{"1", "2"}, Keys(doc(t, `{"l":[{"k":"2"},{"k":"1"},{"k":"1"}]}`), "l", "k"))
	require.Empty(t, SetDiff([]string{"a"}, []string{"a", "b"}, true))
	require.NotEmpty(t, SetDiff([]string{"a"}, []string{"a", "b"}, false))
	require.True(t, LowerBound(doc(t, `{"page":{"total_lower_bound":true}}`)))
	require.False(t, LowerBound(doc(t, `{"truncated":false}`)))
}

func TestDiffScalarTypes(t *testing.T) {
	for _, tc := range []struct {
		a, b  any
		equal bool
	}{
		{false, "false", false},
		{nil, "<nil>", false},
		{float64(1), "1", false},
		{float64(1), 1, true},
		{false, false, true},
	} {
		d := Diff(map[string]any{"value": tc.a}, map[string]any{"value": tc.b}, nil)
		if tc.equal {
			require.Empty(t, d)
		} else {
			require.Contains(t, d, "$.value")
		}
	}
}

func TestCombinations(t *testing.T) {
	params := ParamsFromSchema(map[string]any{
		"properties": map[string]any{
			"identifier": map[string]any{"type": "string"},
			"direction":  map[string]any{"type": "string", "enum": []any{"in", "out"}},
			"limit":      map[string]any{"type": "integer", "maximum": float64(50)},
		},
		"required": []any{"identifier"},
	})
	combos := Combinations(params, []string{"a", "b"}, nil)
	require.NotEmpty(t, combos)
	require.LessOrEqual(t, len(combos), MaxCallsPerSurface)
	for _, c := range combos {
		require.Contains(t, []any{"a", "b"}, c["identifier"], "a required id is always given")
	}
	require.Contains(t, combos, map[string]any{"identifier": "a", "direction": "out"})
	require.Contains(t, combos, map[string]any{"identifier": "a", "limit": 50})
	require.Contains(t, combos, map[string]any{"identifier": "a", "limit": 1})
	require.Contains(t, combos, map[string]any{"identifier": "b"})
	require.Equal(t, "a", Target(combos[0]))
	require.Nil(t, Combinations([]Param{{Name: "q", Type: "string", Required: true}}, nil, nil), "a required free-text argument yields no call")
	require.Equal(t, []map[string]any{{"q": "acme"}}, Combinations([]Param{{Name: "q", Type: "string", Required: true}}, nil, map[string][]any{"q": {"acme"}}))
}

func TestReportResolvesExpectedFailures(t *testing.T) {
	cat := Catalogue{Exempt: Exempt{Exemptions: []Exemption{
		{ID: "P:waits", ExpectedFail: "audit9-a", Reason: "r", ExpiresAt: "2099-01-01"},
		{ID: "P:fixed", ExpectedFail: "audit9-b", Reason: "r", ExpiresAt: "2099-01-01"},
		{ID: "P:never", ExpectedFail: "audit9-c", Reason: "r", ExpiresAt: "2099-01-01"},
		{ID: "P:excused", Reason: "r", ExpiresAt: "2099-01-01"},
		{ID: "CK:aws static", ExpectedFail: "new-static", Reason: "r", ExpiresAt: "2099-01-01"},
		{ID: "Q:static", ExpectedFail: "new-static", Reason: "r", ExpiresAt: "2099-01-01"},
		{ID: "C0:static", ExpectedFail: "new-static", Reason: "r", ExpiresAt: "2099-01-01"},
	}}}
	r := NewReport(cat)
	r.Fail("P:waits", "still broken")
	r.Pass("P:fixed")
	r.Fail("P:excused", "known")
	r.Fail("P:new", "regression")
	r.Pass("P:ok")
	r.Finish()
	status := map[string]string{}
	for _, res := range r.Results {
		status[res.ID] = res.Status
	}
	require.Equal(t, map[string]string{
		"P:waits": StatusExpectedFail, "P:fixed": StatusUnexpectedPass, "P:never": StatusFail,
		"P:excused": StatusExempt, "P:new": StatusFail, "P:ok": StatusPass,
	}, status)
	require.Len(t, r.Failed(), 3)
}

func TestProposeFindsCompanions(t *testing.T) {
	fields := map[string]string{"items[*].n": "number", "items[*].n_known": "boolean", "total": "number", "truncated": "boolean", "x": "number"}
	require.Equal(t, Class{Class: ClassFlagged, Companion: "items[*].n_known", Mode: ModeKnown, Dimension: "collection", Proposed: true}, Propose(fields, "items[*].n"))
	require.Equal(t, ModeLowerBound, Propose(fields, "total").Mode)
	require.Equal(t, "truncated", Propose(fields, "total").Companion)
	require.Equal(t, "graph", Propose(map[string]string{}, "blast_radius").Dimension)
}
