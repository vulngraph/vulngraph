package correctness

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var probeRow = regexp.MustCompile("^\\| `([a-z_]+)` \\|")

// docProbes reads the first column of the probe table under "### Probes" in
// docs/correctness.md.
func docProbes(t *testing.T, page string) []string {
	t.Helper()
	_, section, ok := strings.Cut(page, "\n### Probes\n")
	require.True(t, ok, "docs/correctness.md has no Probes section")
	section, _, _ = strings.Cut(section, "\n### ")
	var names []string
	for _, line := range strings.Split(section, "\n") {
		if m := probeRow.FindStringSubmatch(line); m != nil {
			names = append(names, m[1])
		}
	}
	sort.Strings(names)
	return names
}

// specProbes reads the probe enum of the pin request in the OpenAPI domain file.
func specProbes(t *testing.T, spec string) []string {
	t.Helper()
	_, rest, ok := strings.Cut(spec, "\n                  probe:\n")
	require.True(t, ok, "openapi/domains/correctness.yaml has no probe property")
	_, rest, ok = strings.Cut(rest, "enum: [")
	require.True(t, ok, "the probe property has no enum")
	list, _, ok := strings.Cut(rest, "]")
	require.True(t, ok, "the probe enum is not closed")
	var names []string
	for _, n := range strings.Split(list, ",") {
		names = append(names, strings.TrimSpace(n))
	}
	sort.Strings(names)
	return names
}

// The probe allowlist is written down twice by hand: the docs page's table and
// the OpenAPI pin request's enum. Both must name exactly the registry, so a
// probe added to the code is documented and offered to the UI, and one removed
// leaves no stale promise.
func TestProbeAllowlistIsDocumented(t *testing.T) {
	var want []string
	for _, p := range Probes() {
		want = append(want, p.Name)
	}
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "correctness.md"))
	require.NoError(t, err)
	spec, err := os.ReadFile(filepath.Join("..", "..", "..", "openapi", "domains", "correctness.yaml"))
	require.NoError(t, err)
	require.Equal(t, want, docProbes(t, string(page)), "docs/correctness.md's probe table differs from the registry")
	require.Equal(t, want, specProbes(t, string(spec)), "the OpenAPI probe enum differs from the registry")
}
