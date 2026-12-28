package invariants

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const generatedMarker = "  # --- generated rows: go test ./internal/invariants -run TestParity -update; do not edit below ---\n"

// GeneratedRowID names the generated row for a tool and the route it says it
// mirrors.
func GeneratedRowID(tool, route string) string {
	return "as_get:" + tool + ":" + route
}

// Every tool that says it answers "as GET /api/X" has a parity row (or an
// exemption), the route exists, and the row lists exactly the route's query
// parameters the tool does not take, so a parameter added to one side and
// not the other shows up here.
func TestParityCoversEveryAsGETTool(t *testing.T) {
	cat, err := Load()
	require.NoError(t, err)
	surfaces, err := Discover(repoRoot)
	require.NoError(t, err)
	spec, err := LoadSpec(repoRoot)
	require.NoError(t, err)
	rows := map[string]ParityRow{}
	for _, r := range cat.Parity.Rows {
		require.NotContainsf(t, rows, r.ID, "duplicate parity row %s", r.ID)
		rows[r.ID] = r
		require.Containsf(t, []string{RelEq, RelSetEq, RelSubset, RelEqUnlessLowerBound, RelRelational}, r.Rel, "row %s", r.ID)
		require.Containsf(t, []string{CallerAll, CallerUnlimited, CallerSession, CallerKey, CallerAccountKey}, r.Caller, "row %s", r.ID)
		if r.Rel == RelRelational {
			require.NotEmptyf(t, r.Check, "relational row %s names no check", r.ID)
		} else {
			require.NotEmptyf(t, r.A.Call, "row %s", r.ID)
			require.NotEmptyf(t, r.B.Call, "row %s", r.ID)
		}
		if r.Rel == RelSetEq {
			require.NotEmptyf(t, r.SetKey, "set_eq row %s names no key", r.ID)
		}
	}
	var generated []ParityRow
	for _, tool := range surfaces.Tools {
		for _, route := range tool.RESTRoutes() {
			id := GeneratedRowID(tool.Name, route)
			if !spec.HasGET(route) {
				if _, ok := cat.Exemption("P:" + id); !ok {
					t.Errorf("%s says it answers as GET %s, which the spec does not document", tool.Name, route)
				}
				continue
			}
			var gaps []string
			for _, p := range spec.QueryParams(route) {
				if !slices.Contains(tool.Args, p) {
					gaps = append(gaps, p)
				}
			}
			row := ParityRow{ID: id, Generated: true, Rel: RelEq, Caller: CallerAll,
				A:      Call{Call: SurfaceMCPPrefix + tool.Name, Path: "$"},
				B:      Call{Call: SurfaceGETPrefix + route, Path: "$"},
				Ignore: DefaultParityIgnore, ArgGaps: gaps}
			got, ok := rows[id]
			if ok {
				// A reviewer may give a generated row the arguments both sides
				// need (a required id, the same filter); -update keeps them.
				row.A, row.B, row.Ignore, row.Note = got.A, got.B, got.Ignore, got.Note
			}
			generated = append(generated, row)
			switch {
			case *update:
			case !ok:
				if _, exempt := cat.Exemption("P:" + id); !exempt {
					t.Errorf("no parity row %s: run go test ./internal/invariants -run TestParity -update", id)
				}
			case !slices.Equal(got.ArgGaps, gaps):
				t.Errorf("row %s lists arg_gaps %v; the route's query parameters the tool does not take are %v", id, got.ArgGaps, gaps)
			}
		}
	}
	for _, r := range cat.Parity.Rows {
		if r.Generated && !slices.ContainsFunc(generated, func(g ParityRow) bool { return g.ID == r.ID }) && !*update {
			t.Errorf("generated row %s no longer matches a tool description", r.ID)
		}
	}
	if *update {
		raw, err := os.ReadFile("parity.yaml")
		require.NoError(t, err)
		head, _, found := strings.Cut(string(raw), generatedMarker)
		require.True(t, found, "parity.yaml lost its generated-rows marker")
		require.NoError(t, os.WriteFile("parity.yaml", []byte(head+generatedMarker+generatedRows(generated)), 0o644))
	}
}

func generatedRows(rows []ParityRow) string {
	var b strings.Builder
	q := strconv.Quote
	for _, r := range rows {
		fmt.Fprintf(&b, "  - {id: %s, generated: true, rel: eq, caller: all,\n", q(r.ID))
		args := ""
		if len(r.A.Args) > 0 {
			keys := make([]string, 0, len(r.A.Args))
			for k := range r.A.Args {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			parts := make([]string, len(keys))
			for i, k := range keys {
				v := fmt.Sprint(r.A.Args[k])
				if s, isString := r.A.Args[k].(string); isString {
					v = q(s)
				}
				parts[i] = k + ": " + v
			}
			args = ", args: {" + strings.Join(parts, ", ") + "}"
		}
		fmt.Fprintf(&b, "     a: {call: %s%s, path: %s}, b: {call: %s, path: %s},\n", q(r.A.Call), args, q(r.A.Path), q(r.B.Call), q(r.B.Path))
		ignore := make([]string, len(r.Ignore))
		for i, k := range r.Ignore {
			ignore[i] = q(k)
		}
		gaps := make([]string, len(r.ArgGaps))
		for i, k := range r.ArgGaps {
			gaps[i] = q(k)
		}
		note := ""
		if r.Note != "" {
			note = ",\n     note: " + q(r.Note)
		}
		fmt.Fprintf(&b, "     ignore: [%s], arg_gaps: [%s]%s}\n", strings.Join(ignore, ", "), strings.Join(gaps, ", "), note)
	}
	return b.String()
}
