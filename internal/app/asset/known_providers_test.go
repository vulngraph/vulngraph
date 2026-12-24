package asset

import (
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestKnownProvidersCoverEveryProducer keeps KnownProviders whole: every
// provider a producer gives an asset (emittedValues: literals, Provider
// constants, conversions and values passed through a variable or a helper)
// is listed. MCP refuses a provider filter outside the list, so a provider
// missing from it would make that provider's assets unreachable by filter.
func TestKnownProvidersCoverEveryProducer(t *testing.T) {
	found := loadEmitted(t).providers
	require.Contains(t, found, "aws", "the scan must see the producers")
	var missing []string
	for p, files := range found {
		if p != "" && !slices.Contains(KnownProviders, p) {
			missing = append(missing, p+" ("+files[0]+")")
		}
	}
	sort.Strings(missing)
	require.Empty(t, missing, "providers written by a producer that KnownProviders does not list")
	require.Contains(t, KnownProviders, ProviderUnattributed)
}
