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
	for _, c := range []struct {
		mode    string
		v       any
		present bool
		want    bool
	}{
		{ModeKnown, true, true, true},
		{ModeKnown, false, true, false},
		{ModeKnown, nil, false, true},
		{ModeLowerBound, true, true, false},
		{ModeLowerBound, false, true, true},
		{ModeComplete, false, true, false},
		{ModeUnknownReason, "no inventory", true, false},
		{ModeUnknownReason, "", true, true},
		{ModeUnknownReason, nil, false, true},
		{ModeLowerBound, nil, false, true},
	} {
		require.Equalf(t, c.want, SaysMeasured(c.mode, c.v, c.present), "%+v", c)
	}
}

func subjects() Subjects {
	return NewSubjects(estate.Manifest{Subjects: []estate.Subject{
		{ID: "degraded", Asset: "a", Degraded: []string{"graph"}, UnknownFields: []string{"workloads"}, Twin: "clean"},
		{ID: "floor", Asset: "f", LowerBound: []string{"inventory"}, Twin: "clean"},
		{ID: "clean", Asset: "b", Twin: "degraded"},
	}})
}

func TestCheckKnowness(t *testing.T) {
	flagged := map[string]Class{"items[*].blast": {Class: ClassFlagged, Companion: "items[*].blast_known", Mode: ModeKnown, Dimension: "graph"}}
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
		{"floor count without a lower bound", `{"items":[{"id":"f","packages":2001}]}`,
			map[string]Class{"items[*].packages": {Class: ClassExact, Dimension: "inventory"}}, []string{"K2"}},
		{"floor count saying lower bound", `{"items":[{"id":"f","packages":2001,"packages_lower_bound":true}]}`,
			map[string]Class{"items[*].packages": {Class: ClassFlagged, Companion: "items[*].packages_lower_bound", Mode: ModeLowerBound, Dimension: "inventory"}}, nil},
		{"value about no subject", `{"items":[{"id":"z","blast":0,"blast_known":true}]}`, flagged, nil},
		{"exempt", `{"items":[{"id":"a","blast":0}]}`, map[string]Class{"items[*].blast": {Class: ClassExempt, Reason: "x"}}, nil},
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
