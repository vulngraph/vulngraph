package asset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The image scanner's package assets carry no provider. The facet must name
// them, never an empty key the UI renders as a blank chip, and the label must
// be a filter value that lists exactly them.
func TestUnattributedProviderIsLabelledAndFilterable(t *testing.T) {
	resp := NewSummaryResponse(Summary{Total: 5, ByProvider: map[string]int{"aws": 3, "": 2}, ByType: map[string]int{"package": 2}})
	require.Equal(t, map[string]int{"aws": 3, ProviderUnattributed: 2}, resp.ByProvider)
	_, empty := resp.ByProvider[""]
	require.False(t, empty, "no empty provider key on the wire")

	for name, tc := range map[string]struct {
		provider string
		want     string
		wantArg  bool
	}{
		"unattributed lists the providerless": {provider: ProviderUnattributed, want: "provider = ''"},
		"a named provider binds it":           {provider: "aws", want: "provider = ?", wantArg: true},
	} {
		t.Run(name, func(t *testing.T) {
			q, args, err := listQuery(Filter{Provider: tc.provider})
			require.NoError(t, err)
			require.Contains(t, q, tc.want)
			require.Equal(t, tc.wantArg, len(args) > 0 && args[0] == tc.provider)
		})
	}
	q, _, err := listQuery(Filter{})
	require.NoError(t, err)
	require.NotContains(t, q, "provider =", "no provider means every provider")
}
