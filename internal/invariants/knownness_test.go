package invariants

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const repoRoot = "../.."

// update rewrites knownness.yaml and parity.yaml's generated rows with the
// heuristic's proposals for whatever is unclassified. A proposal carries
// `proposed: true` until a reviewer confirms it.
var update = flag.Bool("update", false, "write proposals for unclassified paths and generated parity rows")

// mcpSnapshot is the checked-in record of the key paths each read tool's
// responses carried in the last integration run (INVARIANT_UPDATE_SNAPSHOT=1).
type mcpSnapshot map[string][]ValuePath

func loadMCPSnapshot(t *testing.T) mcpSnapshot {
	t.Helper()
	raw, err := os.ReadFile("testdata/mcp_keypaths.json")
	require.NoError(t, err)
	var s mcpSnapshot
	require.NoError(t, json.Unmarshal(raw, &s))
	return s
}

func TestCollectionKnownnessCompanions(t *testing.T) {
	cat, err := Load()
	require.NoError(t, err)
	for _, tc := range []struct {
		surface, path  string
		unknown, known any
	}{
		{"GET /api/connectors", "[*].scope_reads", true, false},
		{"GET /api/findings/{id}", "repository_lineage.repositories_observed", "unknown", "complete"},
		{"GET /api/findings/{id}", "repository_lineage.workloads_observed", "truncated", "complete"},
		{"GET /api/findings/{id}", "repository_lineage.workloads_running", "unavailable", "complete"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			c, ok := cat.Knownness.Surfaces[tc.surface][tc.path]
			require.True(t, ok)
			require.Equal(t, ClassFlagged, c.Class)
			require.False(t, c.SaysMeasured(tc.unknown, true))
			require.True(t, c.SaysMeasured(tc.known, true))
		})
	}
}

func TestKnownnessDocRetainsAbsentUnknown(t *testing.T) {
	k := Knownness{Surfaces: map[string]map[string]Class{
		"mcp example": {"score": {Class: ClassFlagged, Companion: "score_known", Mode: ModeKnown, CompanionAbsentUnknown: true, Dimension: "collection"}},
	}}
	require.Contains(t, knownnessDoc(k), "companion_absent_unknown: true")
}

// K4: every numeric or array property of a 2xx GET schema, and every MCP key
// path in the snapshot, has a knownness class; no class names a path that no
// longer exists.
func TestK4EveryValueIsClassified(t *testing.T) {
	cat, err := Load()
	require.NoError(t, err)
	surfaces, err := Discover(repoRoot)
	require.NoError(t, err)
	spec, err := LoadSpec(repoRoot)
	require.NoError(t, err)
	snap := loadMCPSnapshot(t)

	want := map[string][]ValuePath{}
	fields := map[string]map[string]string{}
	for _, route := range surfaces.GETs {
		s := SurfaceGETPrefix + route
		want[s] = spec.ValuePaths(route)
		fields[s] = map[string]string{}
		for _, f := range spec.FieldPaths(route) {
			fields[s][f.Path] = f.Type
		}
	}
	read := map[string]bool{}
	for _, tool := range surfaces.Tools {
		read[tool.Name] = true
		paths, ok := snap[tool.Name]
		if !ok {
			if _, exempt := cat.Exemption("K4:" + SurfaceMCPPrefix + tool.Name); !exempt {
				t.Errorf("mcp %s: no recorded key paths in testdata/mcp_keypaths.json and no K4 exemption", tool.Name)
			}
			continue
		}
		s := SurfaceMCPPrefix + tool.Name
		fields[s] = map[string]string{}
		for _, p := range paths {
			fields[s][p.Path] = p.Type
			if p.Type == "number" || p.Type == "array" {
				want[s] = append(want[s], p)
			}
		}
	}
	for tool := range snap {
		if !read[tool] {
			t.Errorf("testdata/mcp_keypaths.json records %s, which is not an annRead tool", tool)
		}
	}

	var unclassified int
	for s, paths := range want {
		classes := cat.Knownness.Surfaces[s]
		for _, p := range paths {
			c, ok := classes[p.Path]
			if !ok {
				unclassified++
				if *update {
					if cat.Knownness.Surfaces[s] == nil {
						cat.Knownness.Surfaces[s] = map[string]Class{}
					}
					cat.Knownness.Surfaces[s][p.Path] = Propose(fields[s], p.Path)
					continue
				}
				t.Errorf("%s %s (%s) has no knownness class: run go test ./internal/invariants -update and review the proposal", s, p.Path, p.Type)
				continue
			}
			for _, e := range ValidateClass(s, p.Path, c) {
				t.Error(e)
			}
			for _, comp := range []string{c.Companion, c.Floor} {
				if c.Class != ClassFlagged || comp == "" || strings.HasPrefix(comp, "$") {
					continue
				}
				if _, ok := fields[s][comp]; !ok {
					t.Errorf("%s %s: companion %s is not a field of the response", s, p.Path, comp)
				}
			}
		}
	}
	for s, classes := range cat.Knownness.Surfaces {
		for path := range classes {
			if !slices.ContainsFunc(want[s], func(p ValuePath) bool { return p.Path == path }) {
				if *update {
					delete(cat.Knownness.Surfaces[s], path)
					continue
				}
				t.Errorf("knownness.yaml classifies %s %s, which the surface no longer returns", s, path)
			}
		}
	}
	if *update {
		require.NoError(t, os.WriteFile("knownness.yaml", []byte(knownnessDoc(cat.Knownness)), 0o644))
		t.Logf("wrote %d proposals", unclassified)
	}
	proposed := 0
	for _, classes := range cat.Knownness.Surfaces {
		for _, c := range classes {
			if c.Proposed {
				proposed++
			}
		}
	}
	t.Logf("%d classes still proposed, awaiting review", proposed)
}

func TestExemptionsHaveReasonsAndExpiry(t *testing.T) {
	cat, err := Load()
	require.NoError(t, err)
	for _, e := range cat.ValidateExemptions(time.Now()) {
		t.Error(e)
	}
	rows := map[string]bool{}
	for _, r := range cat.Parity.Rows {
		rows[r.ID] = true
	}
	caps := map[string]bool{}
	for _, c := range cat.Caps.Caps {
		caps[c.ID] = true
	}
	for _, e := range cat.Exempt.Exemptions {
		kind, rest, ok := strings.Cut(e.ID, ":")
		require.Truef(t, ok, "exemption id %s is not <check>:<subject>", e.ID)
		switch kind {
		case "P":
			require.Truef(t, rows[rest], "exemption %s names no parity row", e.ID)
		case "C1", "C2":
			require.Truef(t, caps[rest], "exemption %s names no cap", e.ID)
		case "K1", "K2", "K3", "K4", "D1", "D2", "D3", "D4", "D5", "O", "E", "CK", "C0", "Q":
		default:
			t.Errorf("exemption %s: unknown check %s", e.ID, kind)
		}
	}
}

// knownnessDoc renders the catalogue with one flow-style line per path,
// sorted, so a diff shows exactly which classes changed.
func knownnessDoc(k Knownness) string {
	var b strings.Builder
	b.WriteString(knownnessHeader)
	b.WriteString("version: 1\nsurfaces:\n")
	names := make([]string, 0, len(k.Surfaces))
	for s := range k.Surfaces {
		names = append(names, s)
	}
	slices.Sort(names)
	for _, s := range names {
		if len(k.Surfaces[s]) == 0 {
			continue
		}
		fmt.Fprintf(&b, "  %s:\n", strconv.Quote(s))
		paths := make([]string, 0, len(k.Surfaces[s]))
		for p := range k.Surfaces[s] {
			paths = append(paths, p)
		}
		slices.Sort(paths)
		for _, p := range paths {
			c := k.Surfaces[s][p]
			parts := []string{"class: " + c.Class}
			for _, kv := range [][2]string{{"companion", c.Companion}, {"mode", c.Mode}} {
				if kv[1] != "" {
					parts = append(parts, kv[0]+": "+strconv.Quote(kv[1]))
				}
			}
			if len(c.KnownValues) > 0 {
				quoted := make([]string, len(c.KnownValues))
				for i, v := range c.KnownValues {
					quoted[i] = strconv.Quote(v)
				}
				parts = append(parts, "known_values: ["+strings.Join(quoted, ", ")+"]")
			}
			for _, kv := range [][2]string{{"floor", c.Floor}, {"floor_mode", c.FloorMode}, {"dimension", c.Dimension}, {"reason", c.Reason}} {
				if kv[1] != "" {
					parts = append(parts, kv[0]+": "+strconv.Quote(kv[1]))
				}
			}
			if c.NullIsUnknown {
				parts = append(parts, "null_is_unknown: true")
			}
			if c.CompanionAbsentUnknown {
				parts = append(parts, "companion_absent_unknown: true")
			}
			if c.Proposed {
				parts = append(parts, "proposed: true")
			}
			fmt.Fprintf(&b, "    %s: {%s}\n", strconv.Quote(p), strings.Join(parts, ", "))
		}
	}
	return b.String()
}

const knownnessHeader = `# Knownness catalogue (ADR 118, docs/invariants.md). Every numeric or array
# value a read surface returns is classified:
#   exact    the value is always a measurement; 0 and [] mean none.
#   flagged  a companion field says whether it was measured: mode known
#            (bool, true = measured), lower_bound (bool, true = a floor),
#            complete (bool, true = every input read), unknown_reason
#            (string, non-empty = not measured), enum_known (string, one of
#            known_values = measured), inverted_bool (bool, true = not
#            measured), nonempty_means_known (string, non-empty = measured)
#            or count_zero_means_known (number, 0 = measured). floor is a
#            second companion saying the value is a floor (floor_mode
#            lower_bound, the default, or complete). dimension names the input.
#   exempt   not checked, with a reason.
# null_is_unknown: true says a null value is the surface's "not measured".
# companion_absent_unknown: true says an omitted companion means unmeasured.
# proposed: true marks the heuristic's guess; a reviewer deletes it to confirm.
# Regenerate proposals with: go test ./internal/invariants -run TestK4 -update
`
