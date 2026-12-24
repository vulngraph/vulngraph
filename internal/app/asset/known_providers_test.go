package asset

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestKnownProvidersCoverEveryProducer keeps KnownProviders whole: every
// provider a collector or scanner writes as a literal, and every Provider
// constant, is listed. MCP refuses a provider filter outside the list, so a
// provider missing from it would make that provider's assets unreachable by
// filter.
func TestKnownProvidersCoverEveryProducer(t *testing.T) {
	literal := regexp.MustCompile(`Provider:\s+"([a-z_]+)"`)
	constant := regexp.MustCompile(`Provider[A-Za-z]*\s+Provider = "([a-z_]+)"`)
	found := map[string]string{}
	for _, root := range []string{"../../collect", "../../scanner", "."} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, re := range []*regexp.Regexp{literal, constant} {
				for _, m := range re.FindAllStringSubmatch(string(src), -1) {
					found[m[1]] = path
				}
			}
			return nil
		})
		require.NoError(t, err)
	}
	require.Contains(t, found, "aws", "the scan must see the producers")
	var missing []string
	for p, path := range found {
		if !slices.Contains(KnownProviders, p) {
			missing = append(missing, p+" ("+path+")")
		}
	}
	sort.Strings(missing)
	require.Empty(t, missing, "providers written by a producer that KnownProviders does not list")
	require.Contains(t, KnownProviders, ProviderUnattributed)
}
