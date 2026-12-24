package coverage

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The Findings source filter and every row's source label read one map,
// FINDING_SOURCES in frontend/src/lib/labels.ts. A source the tree can produce
// that the map does not name is missing from the filter and shows as a raw key.
func TestFrontendSourceLabelsCoverEveryDeclaredSource(t *testing.T) {
	declared, err := DeclaredSources("../../..")
	require.NoError(t, err)
	labelled := frontendSourceKeys(t, "../../../frontend/src/lib/labels.ts")
	for _, s := range declared {
		require.Containsf(t, labelled, s, "frontend FINDING_SOURCES has no label for the declared source %q", s)
	}
}

var sourceKeyLine = regexp.MustCompile(`^\s*([a-z0-9_]+):\s*"`)

// frontendSourceKeys reads the keys of the FINDING_SOURCES object literal.
func frontendSourceKeys(t *testing.T, path string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	src := string(raw)
	start := strings.Index(src, "export const FINDING_SOURCES")
	require.NotEqual(t, -1, start, "FINDING_SOURCES not found in %s", path)
	body := src[start:]
	end := strings.Index(body, "\n};")
	require.NotEqual(t, -1, end, "FINDING_SOURCES is not closed in %s", path)
	keys := map[string]bool{}
	for _, line := range strings.Split(body[:end], "\n") {
		if m := sourceKeyLine.FindStringSubmatch(line); m != nil {
			keys[m[1]] = true
		}
	}
	require.NotEmpty(t, keys, "FINDING_SOURCES has no keys")
	return keys
}
