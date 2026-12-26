package finding

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A list row reads the verdict enrichment stored in the reason, in the same
// words as asset.PublicAccessOf, so the list badge and the finding page agree.
func TestPublicAccessShown(t *testing.T) {
	for _, tc := range []struct {
		reason string
		want   string
	}{
		{MustFixReasonPublicAccessObserved, asset.PublicAccessObserved},
		{MustFixReasonPublicAccessPossible, asset.PublicAccessPossibly},
		{RoutineReason, ""},
		{"", ""},
	} {
		require.Equal(t, tc.want, Finding{MustFixClass: "routine", MustFixReason: tc.reason}.PublicAccessShown(), tc.reason)
	}
}
