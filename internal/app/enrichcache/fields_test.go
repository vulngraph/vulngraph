package enrichcache

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// withFields swaps the registry for one test.
func withFields(t *testing.T, fields []FieldLogic) {
	t.Helper()
	require.NoError(t, ValidateFields(fields))
	prev := Fields
	Fields = fields
	t.Cleanup(func() { Fields = prev })
}

// bumped is the registry with one more version of f, scoped to s.
func bumped(base []FieldLogic, f Field, s Scope) []FieldLogic {
	out := make([]FieldLogic, len(base))
	copy(out, base)
	for i, l := range out {
		if l.Field == f {
			bumps := append([]Bump(nil), l.Bumps...)
			out[i].Bumps = append(bumps, Bump{Version: l.Current() + 1, Scope: s, Why: "test"})
		}
	}
	return out
}

// baselineFields lets the generic versioning tests exercise a synthetic v1
// registry independently of the deployed, scoped workflow bump.
func baselineFields() []FieldLogic {
	out := make([]FieldLogic, len(Fields))
	copy(out, Fields)
	for i := range out {
		out[i].Bumps = append([]Bump(nil), out[i].Bumps[0])
	}
	return out
}

var (
	guardduty = Key{Source: "aws_guardduty", CheckID: "Recon:EC2/PortProbe", Type: "threat"}
	coverage  = Key{Source: "aws_guardduty", CheckID: "guardduty-coverage", Type: "coverage"}
	pkg       = Key{Source: "supply_chain", CheckID: "CVE-2026-0001", Type: "vulnerable_dependency"}
	cspm      = Key{Source: "cspm", CheckID: "aws-s3-public", Type: "misconfiguration"}
	threatFix = Scope{Sources: []string{"aws_guardduty"}}
)

// The registry is well formed, and at its baseline every finding is scored,
// and every pass watermark reads, as the global version it replaced: no row
// stored before per-field versions misses the change gate or needs a pass.
func TestFieldRegistryIsWellFormed(t *testing.T) {
	withFields(t, baselineFields())
	require.NoError(t, ValidateFields(Fields))
	require.Equal(t, LogicVersion, Signature())
	for _, k := range []Key{{}, guardduty, pkg, cspm} {
		require.Equal(t, LogicVersion, VerdictVersion(k))
		require.Empty(t, StaleFields(Stored{Legacy: LogicVersion}, k), "a baseline row is current")
		require.True(t, PlanFor(Stored{Legacy: LogicVersion, Versions: VersionsFor(k)}, k).Empty())
	}
	require.True(t, LogicVersionHotScope().Empty(), "the baseline declares no scoped bump")
}

func TestHotScopeDeduplicatesAcrossFields(t *testing.T) {
	scope := Scope{Sources: []string{"cspm"}, CheckIDs: []string{"check-a", "check-b"}}
	fields := bumped(baselineFields(), FieldScore, scope)
	fields = bumped(fields, FieldMustFix, scope)
	withFields(t, fields)
	hot := LogicVersionHotScope()
	require.Equal(t, []string{"cspm"}, hot.Sources)
	require.Equal(t, []string{"check-a", "check-b"}, hot.CheckIDs)
}

func TestValidateFieldsRejectsMalformedDeclarations(t *testing.T) {
	ok := func() FieldLogic {
		return FieldLogic{Field: "a", Columns: []string{"x"}, Bumps: []Bump{{Version: 1, Scope: baselineScope, Why: "w"}}}
	}
	for name, mutate := range map[string]func([]FieldLogic) []FieldLogic{
		"duplicate field": func(f []FieldLogic) []FieldLogic { return append(f, f[0]) },
		"column owned twice": func(f []FieldLogic) []FieldLogic {
			b := ok()
			b.Field, b.Columns = "b", []string{"x"}
			return append(f, b)
		},
		"no bumps":             func(f []FieldLogic) []FieldLogic { f[0].Bumps = nil; return f },
		"first bump is scoped": func(f []FieldLogic) []FieldLogic { f[0].Bumps[0].Scope = threatFix; return f },
		"versions skip": func(f []FieldLogic) []FieldLogic {
			f[0].Bumps = append(f[0].Bumps, Bump{Version: 3, Scope: threatFix, Why: "w"})
			return f
		},
		"bump names no scope": func(f []FieldLogic) []FieldLogic {
			f[0].Bumps = append(f[0].Bumps, Bump{Version: 2, Why: "w"})
			return f
		},
		"bump gives no reason": func(f []FieldLogic) []FieldLogic {
			f[0].Bumps = append(f[0].Bumps, Bump{Version: 2, Scope: threatFix})
			return f
		},
		"unknown dependency": func(f []FieldLogic) []FieldLogic { f[0].DependsOn = []Field{"nope"}; return f },
		"depends on itself":  func(f []FieldLogic) []FieldLogic { f[0].DependsOn = []Field{"a"}; return f },
		"backfill writes other": func(f []FieldLogic) []FieldLogic {
			f[0].Backfill = &Backfill{Writes: map[string]string{"y": ""}}
			return f
		},
		"backfill leaves a column unchecked": func(f []FieldLogic) []FieldLogic {
			f[0].Columns = []string{"x", "y"}
			f[0].Backfill = &Backfill{Writes: map[string]string{"x": ""}}
			return f
		},
		"cycle": func(f []FieldLogic) []FieldLogic {
			b := ok()
			b.Field, b.Columns, b.DependsOn = "b", nil, []Field{"a"}
			f[0].DependsOn = []Field{"b"}
			return append(f, b)
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, ValidateFields([]FieldLogic{ok()}))
			require.Error(t, ValidateFields(mutate([]FieldLogic{ok()})))
		})
	}
}

func TestScopeMatches(t *testing.T) {
	tests := []struct {
		name  string
		scope Scope
		key   Key
		want  bool
	}{
		{"all", Scope{All: true}, cspm, true},
		{"source", threatFix, guardduty, true},
		{"other source", threatFix, cspm, false},
		{"check id", Scope{CheckIDs: []string{"aws-s3-public"}}, cspm, true},
		{"type", Scope{Types: []string{"coverage"}}, coverage, true},
		{"other type", Scope{Types: []string{"coverage"}}, guardduty, false},
		{"any list matches", Scope{Sources: []string{"iac"}, Types: []string{"misconfiguration"}}, cspm, true},
		{"an unstored key is in every scope", threatFix, Key{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.scope.Matches(tc.key))
		})
	}
}

// A field is stale for a finding only when a bump in its scope moved past
// the version stored, or the row predates the baseline; a scoped bump leaves
// every other finding's stored version current.
func TestStaleFields(t *testing.T) {
	withFields(t, baselineFields())
	withFields(t, bumped(Fields, FieldMustFix, threatFix))
	baseline := Stored{Legacy: LogicVersion}
	current := func(k Key) Stored { return Stored{Legacy: LogicVersion, Versions: VersionsFor(k)} }
	tests := []struct {
		name   string
		stored Stored
		key    Key
		want   []Field
	}{
		{"in scope, stored before the bump", baseline, guardduty, []Field{FieldMustFix}},
		{"out of scope, stored before the bump", baseline, cspm, nil},
		{"in scope, stored after the bump", current(guardduty), guardduty, nil},
		{"unstored key, stored before the bump", baseline, Key{}, []Field{FieldMustFix}},
		{"another global version", Stored{Legacy: "v37"}, cspm, fieldNames()},
		{"never recorded", Stored{}, cspm, fieldNames()},
		{"a version from a newer deploy", Stored{Legacy: LogicVersion, Versions: Versions{FieldMustFix: 9, FieldScore: 1, FieldSafety: 1, FieldDependents: 1, FieldRouting: 1, FieldConsistency: 1, FieldBelief: 1}}, cspm, []Field{FieldMustFix}},
		{"a field added since is never computed", Stored{Legacy: LogicVersion, Versions: Versions{FieldMustFix: 2}}, guardduty,
			[]Field{FieldDependents, FieldSafety, FieldScore, FieldRouting, FieldConsistency, FieldBelief}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, StaleFields(tc.stored, tc.key))
		})
	}
}

func fieldNames() []Field {
	var out []Field
	for _, l := range Fields {
		out = append(out, l.Field)
	}
	return out
}

// The cascade reaches every field that reads a field's output, directly or
// through another, and no other.
func TestDependentsCascade(t *testing.T) {
	withFields(t, baselineFields())
	tests := map[Field][]Field{
		FieldDependents:  {FieldSafety, FieldConsistency, FieldBelief},
		FieldSafety:      {FieldConsistency, FieldBelief},
		FieldMustFix:     {FieldConsistency, FieldBelief},
		FieldScore:       {FieldRouting, FieldConsistency, FieldBelief},
		FieldRouting:     nil,
		FieldConsistency: {FieldBelief},
		FieldBelief:      nil,
	}
	require.Len(t, tests, len(Fields), "every field's cascade is pinned")
	for f, want := range tests {
		require.Equal(t, want, Dependents(f), f)
	}
}

// A stale re-scored field re-scores it and its cascade; a stale backfilled
// field alone is a backfill, which stops at the field until its checked
// column moves; both together are one re-score that recomputes the
// backfilled field too.
func TestPlanFor(t *testing.T) {
	withFields(t, baselineFields())
	both := bumped(bumped(Fields, FieldMustFix, threatFix), FieldDependents, Scope{All: true})
	tests := []struct {
		name   string
		fields []FieldLogic
		key    Key
		want   Plan
	}{
		{"nothing moved", Fields, cspm, Plan{}},
		{"must-fix bump in scope", bumped(Fields, FieldMustFix, threatFix), guardduty,
			Plan{Rescore: []Field{FieldMustFix, FieldConsistency, FieldBelief}}},
		{"must-fix bump out of scope", bumped(Fields, FieldMustFix, threatFix), cspm, Plan{}},
		{"score bump cascades to routing", bumped(Fields, FieldScore, Scope{Types: []string{"vulnerable_dependency"}}), pkg,
			Plan{Rescore: []Field{FieldScore, FieldRouting, FieldConsistency, FieldBelief}}},
		{"dependents bump is a backfill", bumped(Fields, FieldDependents, Scope{All: true}), cspm,
			Plan{Backfill: []Field{FieldDependents}}},
		{"both: one re-score", both, guardduty,
			Plan{Rescore: []Field{FieldDependents, FieldMustFix, FieldConsistency, FieldBelief}}},
		{"both, must-fix out of scope: backfill only", both, cspm, Plan{Backfill: []Field{FieldDependents}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			withFields(t, tc.fields)
			require.Equal(t, tc.want, PlanFor(Stored{Legacy: LogicVersion}, tc.key))
		})
	}
}

// Bumping one field selects only the findings whose output it can change:
// over a corpus shaped like production's (the counts of each source's open
// findings), a must-fix bump scoped to GuardDuty re-scores its 11 findings
// and no other, and the dependents backfill re-scores none.
func TestBumpSelectsOnlyRowsInScope(t *testing.T) {
	withFields(t, baselineFields())
	corpus := map[Key]int{
		pkg: 46606, {Source: "vm_vuln", Type: "vulnerable_package"}: 33719, cspm: 23306,
		{Source: "cspm", Type: "ciem_privesc"}: 2778, {Source: "iac", Type: "misconfiguration"}: 2637,
		{Source: "ghas_code_scanning", Type: "code_vulnerability"}: 713, guardduty: 10, coverage: 1,
	}
	count := func(want func(Plan) bool) int {
		n := 0
		for k, rows := range corpus {
			if want(PlanFor(Stored{Legacy: LogicVersion}, k)) {
				n += rows
			}
		}
		return n
	}
	rescored := func(p Plan) bool { return len(p.Rescore) > 0 }
	backfilledOnly := func(p Plan) bool { return len(p.Rescore) == 0 && len(p.Backfill) > 0 }

	base := Fields
	withFields(t, bumped(base, FieldMustFix, threatFix))
	require.Equal(t, 11, count(rescored))
	require.Equal(t, 0, count(backfilledOnly))

	withFields(t, bumped(base, FieldDependents, Scope{All: true}))
	require.Equal(t, 0, count(rescored))
	require.Equal(t, 109770, count(backfilledOnly))
}

// A scoped bump moves the fingerprint of only the findings in its scope, so
// only they miss the change gate; their context fingerprint never moves (the
// version-only re-score skip). A backfilled field's bump moves none.
func TestScopedBumpMovesOnlyInScopeFingerprints(t *testing.T) {
	withFields(t, baselineFields())
	in := func(k Key) FingerprintInput {
		return FingerprintInput{FindingID: "f", Source: k.Source, CheckID: k.CheckID, Type: k.Type, Severity: "high", ResourceID: "r"}
	}
	before := map[Key][2]string{}
	for _, k := range []Key{guardduty, cspm} {
		before[k] = [2]string{Fingerprint(in(k)), ContextFingerprint(in(k))}
	}

	base := Fields
	withFields(t, bumped(base, FieldMustFix, threatFix))
	require.NotEqual(t, before[guardduty][0], Fingerprint(in(guardduty)), "in scope: the gate misses")
	require.Equal(t, before[guardduty][1], ContextFingerprint(in(guardduty)))
	require.Equal(t, before[cspm][0], Fingerprint(in(cspm)), "out of scope: the gate holds")
	require.Equal(t, LogicVersion+"+must_fix.2", VerdictVersion(guardduty))
	require.Equal(t, LogicVersion+"+must_fix.2", Signature())
	require.Equal(t, HotScope{Sources: []string{"aws_guardduty"}}, LogicVersionHotScope())

	withFields(t, bumped(base, FieldDependents, Scope{All: true}))
	for k, fp := range before {
		require.Equal(t, fp[0], Fingerprint(in(k)), "a backfilled field never misses the gate")
	}
	require.Equal(t, LogicVersion+"+dependents.2", Signature(), "but the pass watermark moves, so the backfill runs")
}

func TestEncode(t *testing.T) {
	require.Equal(t, LogicVersion, Encode(Versions{FieldScore: 1}, nil))
	require.Equal(t, LogicVersion+"+must_fix.3+score.2", Encode(Versions{FieldScore: 2, FieldMustFix: 3, FieldSafety: 1}, nil))
	require.Equal(t, LogicVersion+"+score.2", Encode(Versions{FieldScore: 2, FieldDependents: 4}, verdict))
	require.Equal(t, "v37+score.2", storedVersion("v37", Versions{FieldScore: 2}))
}

func TestWorkflowRiskVersionsAreScoped(t *testing.T) {
	require.NoError(t, ValidateFields(Fields))
	for _, id := range workflowRiskScope.CheckIDs {
		key := Key{Source: "cspm", CheckID: id}
		require.Equal(t, 2, VersionsFor(key)[FieldScore])
		require.Equal(t, 2, VersionsFor(key)[FieldMustFix])
	}
	require.Equal(t, 1, VersionsFor(cspm)[FieldScore])
	require.Equal(t, 1, VersionsFor(cspm)[FieldMustFix])
}
