package enrichcache

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Field is one group of stored enrichment outputs: the columns one computation
// writes. Each field carries its own logic version (ADR 116), so a fix to one
// computation re-scores only the findings whose output it can change, instead
// of every finding (the single global LogicVersion it replaces).
type Field string

const (
	// FieldDependents is the inbound dependents count and what it measured
	// (asset.MeasureDependents). It is filled by a backfill, never by a
	// re-score of its own (see Backfill).
	FieldDependents Field = "dependents"
	// FieldSafety is the "safe to fix" class, the idle flag and the fix hint
	// (enrich assessSafety). It reads the dependents count.
	FieldSafety Field = "safety"
	// FieldMustFix is the must-fix class and its reason (enrich assessMustFix).
	FieldMustFix Field = "must_fix"
	// FieldScore is the score, its band and the per-source factors (enrich
	// gather and Aggregate).
	FieldScore Field = "score"
	// FieldRouting is the owner and environment (enrich routingOf). Runner
	// routing runs only for a package scored into the high band, so it reads
	// the score.
	FieldRouting Field = "routing"
	// FieldConsistency is the scoring-consistency gate. It owns no column: it
	// rewrites the score, the must-fix class and the safety class.
	FieldConsistency Field = "consistency"
	// FieldBelief is the grounded true-severity belief formed from the
	// verdict (the beliefs table, not finding_enrichment).
	FieldBelief Field = "belief"
)

// Key is what a bump's scope matches a finding on. The zero Key is a finding
// whose key was never stored (an enrich_cache row written before keys were):
// it matches every scope, so a scoped bump never skips it.
type Key struct {
	Source, CheckID, Type string
}

// Unknown reports a key that was never stored.
func (k Key) Unknown() bool { return k.Source == "" }

// Scope names the findings a bump can change. A finding is in it when any
// list matches (a superset is safe: it only re-scores more). All is every
// finding. TestFieldOutputsStayInScope (internal/app/enrich) fails a bump
// whose outputs moved outside its scope.
type Scope struct {
	All      bool
	Sources  []string
	CheckIDs []string
	Types    []string
}

// Matches reports whether k is in s.
func (s Scope) Matches(k Key) bool {
	return s.All || k.Unknown() || slices.Contains(s.Sources, k.Source) ||
		slices.Contains(s.CheckIDs, k.CheckID) || slices.Contains(s.Types, k.Type)
}

func (s Scope) empty() bool {
	return !s.All && len(s.Sources) == 0 && len(s.CheckIDs) == 0 && len(s.Types) == 0
}

// Bump is one version of a field's logic: what changed, and which findings
// the change can move.
type Bump struct {
	Version int
	Scope   Scope
	Why     string
}

// Backfill declares a field a backfill fills alone, without re-scoring
// (ADR 116). Writes are the columns it rewrites in place, each with the value
// that reads unknown: the column's DEFAULT, so a row not yet backfilled reads
// unknown, never clean (TestBackfillColumnsDefaultToUnknown). Checks are the
// columns it recomputes only to compare, because another field reads them: a
// row whose checked column moved is handed to a re-score instead, which is
// how the cascade into the reading field reaches only the rows it must.
type Backfill struct {
	Writes map[string]string
	Checks []string
}

// FieldLogic declares one field: its columns, the fields whose outputs it
// reads (DependsOn), and its version history, oldest first. Bumps[0] is
// version 1. Baseline marks a field that existed at the global LogicVersion
// it replaced: a row stored before per-field versions holds version 1 of
// every baseline field and nothing of a field added since.
type FieldLogic struct {
	Field     Field
	Columns   []string
	DependsOn []Field
	Backfill  *Backfill
	Baseline  bool
	Bumps     []Bump
}

// Current is the field's deployed version.
func (l FieldLogic) Current() int { return l.Bumps[len(l.Bumps)-1].Version }

// VersionFor is the version of the field a finding with key k is computed
// under: the newest bump whose scope holds k. A bump outside k's scope does
// not change k's output, so k's stored version 1 stays current under it.
func (l FieldLogic) VersionFor(k Key) int {
	for i := len(l.Bumps) - 1; i >= 0; i-- {
		if l.Bumps[i].Scope.Matches(k) {
			return l.Bumps[i].Version
		}
	}
	return 0
}

var baselineScope = Scope{All: true}

const baselineWhy = "the enrichment logic of global LogicVersion v38"

// workflowRiskScope is restricted to the checks whose score or urgency uses
// workflow targets and GitHub OIDC trust posture.
var workflowRiskScope = Scope{CheckIDs: []string{
	"github-workflow-pull-request-target-checkout", "github-workflow-expression-injection",
	"github-workflow-run-fork-artifact", "github-workflow-self-hosted-runner-public-repo",
	"github-app-key-untrusted-job", "github-app-public-input-private-access",
	"github-workflow-public-input-cloud-aws", "github-workflow-public-input-cloud-gcp", "github-workflow-public-input-cloud-azure",
	"github-workflow-unpinned-action", "aws-iam-github-oidc-unscoped-subject", "aws-iam-github-oidc-wildcard-repo",
}}

// Fields is the registry: every stored enrichment output, declared once. To
// change a field's logic, append a Bump with the next version and the scope
// the change can reach; never edit a released bump.
var Fields = []FieldLogic{
	{
		Field:   FieldDependents,
		Columns: []string{"dependents", "dependents_read"},
		Backfill: &Backfill{
			Writes: map[string]string{"dependents_read": ""},
			Checks: []string{"dependents"},
		},
		Baseline: true,
		Bumps:    []Bump{{Version: 1, Scope: baselineScope, Why: baselineWhy}},
	},
	{
		Field:     FieldSafety,
		Columns:   []string{"safety_class", "unused", "fix_target"},
		DependsOn: []Field{FieldDependents},
		Baseline:  true,
		Bumps:     []Bump{{Version: 1, Scope: baselineScope, Why: baselineWhy}},
	},
	{
		Field:    FieldMustFix,
		Columns:  []string{"must_fix_class", "must_fix_reason"},
		Baseline: true,
		Bumps:    []Bump{{Version: 1, Scope: baselineScope, Why: baselineWhy}, {Version: 2, Scope: workflowRiskScope, Why: "workflow and GitHub OIDC urgency"}},
	},
	{
		Field:    FieldScore,
		Columns:  []string{"score", "score_band"},
		Baseline: true,
		Bumps:    []Bump{{Version: 1, Scope: baselineScope, Why: baselineWhy}, {Version: 2, Scope: workflowRiskScope, Why: "workflow and GitHub OIDC risk floors"}, {Version: 3, Scope: Scope{Sources: []string{"base_image"}}, Why: "modeled reach for base image findings"}},
	},
	{
		Field:     FieldRouting,
		Columns:   []string{"owner_team", "owner_source", "owner_confidence", "environment"},
		DependsOn: []Field{FieldScore},
		Baseline:  true,
		Bumps:     []Bump{{Version: 1, Scope: baselineScope, Why: baselineWhy}},
	},
	{
		Field:     FieldConsistency,
		DependsOn: []Field{FieldScore, FieldMustFix, FieldSafety},
		Baseline:  true,
		Bumps:     []Bump{{Version: 1, Scope: baselineScope, Why: baselineWhy}},
	},
	{
		Field:     FieldBelief,
		DependsOn: []Field{FieldScore, FieldMustFix, FieldConsistency},
		Baseline:  true,
		Bumps:     []Bump{{Version: 1, Scope: baselineScope, Why: baselineWhy}},
	},
}

// UnversionedColumns are the finding_enrichment columns no field computes:
// the key, the argMax version, and the KEV flag the KEV refresh writes
// (enrich carries it forward). TestEveryEnrichmentColumnHasOneField
// (internal/app/finding) holds every other column to exactly one field.
var UnversionedColumns = []string{"id", "enriched_at", "known_exploited"}

// Logic returns the declaration of f; false for an unknown field.
func Logic(f Field) (FieldLogic, bool) {
	for _, l := range Fields {
		if l.Field == f {
			return l, true
		}
	}
	return FieldLogic{}, false
}

// Versions is a finding's version of each field.
type Versions map[Field]int

// VersionsFor is the version of every field a finding with key k is computed
// under now: what a full enrichment stores.
func VersionsFor(k Key) Versions {
	out := make(Versions, len(Fields))
	for _, l := range Fields {
		out[l.Field] = l.VersionFor(k)
	}
	return out
}

// baselineVersions is what a row stored before per-field versions holds.
func baselineVersions() Versions {
	out := Versions{}
	for _, l := range Fields {
		if l.Baseline {
			out[l.Field] = 1
		}
	}
	return out
}

// Stored is the logic a finding's stored verdict was computed under: the
// global LogicVersion of its row and its per-field versions. Versions empty
// is a row stored before per-field versions: version 1 of every baseline
// field.
type Stored struct {
	Legacy   string
	Versions Versions
}

// version is the stored version of f; 0 when f was never computed.
func (s Stored) version(f Field) int {
	if len(s.Versions) == 0 {
		return baselineVersions()[f]
	}
	return s.Versions[f]
}

// StaleFields are the fields of a finding with key k whose stored version is
// not the one it is computed under now, in registry order. A row stored under
// another global LogicVersion predates per-field versions' baseline, so every
// field is stale.
func StaleFields(s Stored, k Key) []Field {
	var out []Field
	for _, l := range Fields {
		if s.Legacy != LogicVersion || s.version(l.Field) != l.VersionFor(k) {
			out = append(out, l.Field)
		}
	}
	return out
}

// Dependents is the cascade of f: every field that reads f's output, directly
// or through another field, in registry order.
func Dependents(f Field) []Field {
	reached := map[Field]bool{}
	for changed := true; changed; {
		changed = false
		for _, l := range Fields {
			if reached[l.Field] {
				continue
			}
			for _, d := range l.DependsOn {
				if d == f || reached[d] {
					reached[l.Field], changed = true, true
					break
				}
			}
		}
	}
	var out []Field
	for _, l := range Fields {
		if reached[l.Field] {
			out = append(out, l.Field)
		}
	}
	return out
}

// Plan is what a finding needs: Rescore, the fields a re-score must
// recompute (the stale fields that are not backfilled, and every field that
// reads them); or, when nothing needs re-scoring, Backfill, the stale fields
// a backfill fills alone. A backfill hands a row whose checked column moved
// to a re-score of that field's dependents (Backfill.Checks).
type Plan struct {
	Rescore  []Field
	Backfill []Field
}

// Empty reports a finding on the current logic.
func (p Plan) Empty() bool { return len(p.Rescore) == 0 && len(p.Backfill) == 0 }

// PlanFor is the plan for a finding with key k whose verdict is stored under s.
func PlanFor(s Stored, k Key) Plan {
	var rescore, backfill []Field
	set := map[Field]bool{}
	for _, f := range StaleFields(s, k) {
		l, _ := Logic(f)
		if l.Backfill != nil {
			backfill = append(backfill, f)
			continue
		}
		set[f] = true
		for _, d := range Dependents(f) {
			set[d] = true
		}
	}
	if len(set) == 0 {
		return Plan{Backfill: backfill}
	}
	// A re-score recomputes the stale backfilled fields too.
	for _, f := range backfill {
		set[f] = true
	}
	for _, l := range Fields {
		if set[l.Field] {
			rescore = append(rescore, l.Field)
		}
	}
	return Plan{Rescore: rescore}
}

// Encode is the stored form of the global LogicVersion and v: the global
// version, then "+field.N" for every field of v above version 1, sorted.
// Version 1 of every field is the bare global version, so encoding needs no
// migration: a row on the baseline encodes as it always did.
func Encode(v Versions, include func(FieldLogic) bool) string {
	var parts []string
	for _, l := range Fields {
		if n, ok := v[l.Field]; ok && n != 1 && (include == nil || include(l)) {
			parts = append(parts, string(l.Field)+"."+strconv.Itoa(n))
		}
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		return LogicVersion
	}
	return LogicVersion + "+" + strings.Join(parts, "+")
}

// verdict reports a field a re-score recomputes: every field a backfill does
// not fill.
func verdict(l FieldLogic) bool { return l.Backfill == nil }

// VerdictVersion is the logic version a finding with key k is scored under:
// the fingerprint prefix (Fingerprint). It moves only when a bump of a
// re-scored field reaches k, so a scoped bump misses the change gate of only
// the findings in its scope, and a backfilled field misses none.
func VerdictVersion(k Key) string { return Encode(VersionsFor(k), verdict) }

// Signature is every field's deployed version, scopes aside: the watermark a
// completed pass records (FullPassNeeded). The baseline signature is the bare
// global version, the watermark the pass before per-field versions recorded.
func Signature() string {
	v := Versions{}
	for _, l := range Fields {
		v[l.Field] = l.Current()
	}
	return Encode(v, nil)
}

// ValidateFields reports the first malformed declaration: an unknown or
// cyclic dependency, a column owned twice, a history that does not count up
// from a version 1 over every finding, or a later bump that names nothing.
func ValidateFields(fields []FieldLogic) error {
	known := map[Field]bool{}
	owner := map[string]Field{}
	for _, l := range fields {
		if known[l.Field] {
			return fmt.Errorf("field %s declared twice", l.Field)
		}
		known[l.Field] = true
		for _, c := range l.Columns {
			if prev, ok := owner[c]; ok {
				return fmt.Errorf("column %s owned by %s and %s", c, prev, l.Field)
			}
			owner[c] = l.Field
		}
		if len(l.Bumps) == 0 || l.Bumps[0].Version != 1 || !l.Bumps[0].Scope.All {
			return fmt.Errorf("field %s: the first bump must be version 1 over every finding", l.Field)
		}
		for i, b := range l.Bumps {
			if b.Version != i+1 {
				return fmt.Errorf("field %s: bump %d is version %d, want %d", l.Field, i, b.Version, i+1)
			}
			if b.Scope.empty() || b.Why == "" {
				return fmt.Errorf("field %s: version %d names no scope or no reason", l.Field, b.Version)
			}
		}
		if l.Backfill != nil {
			for c := range l.Backfill.Writes {
				if !slices.Contains(l.Columns, c) {
					return fmt.Errorf("field %s: backfill writes %s, not one of its columns", l.Field, c)
				}
			}
			for _, c := range l.Backfill.Checks {
				if !slices.Contains(l.Columns, c) {
					return fmt.Errorf("field %s: backfill checks %s, not one of its columns", l.Field, c)
				}
			}
			if len(l.Backfill.Writes)+len(l.Backfill.Checks) != len(l.Columns) {
				return fmt.Errorf("field %s: a backfilled field's every column is written or checked", l.Field)
			}
		}
	}
	for _, l := range fields {
		for _, d := range l.DependsOn {
			if !known[d] {
				return fmt.Errorf("field %s depends on unknown field %s", l.Field, d)
			}
		}
	}
	return acyclic(fields)
}

func acyclic(fields []FieldLogic) error {
	deps := map[Field][]Field{}
	for _, l := range fields {
		deps[l.Field] = l.DependsOn
	}
	state := map[Field]int{} // 1 visiting, 2 done
	var visit func(Field) error
	visit = func(f Field) error {
		switch state[f] {
		case 1:
			return fmt.Errorf("field %s depends on itself", f)
		case 2:
			return nil
		}
		state[f] = 1
		for _, d := range deps[f] {
			if err := visit(d); err != nil {
				return err
			}
		}
		state[f] = 2
		return nil
	}
	for _, l := range fields {
		if err := visit(l.Field); err != nil {
			return err
		}
	}
	return nil
}
