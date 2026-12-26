package asset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPublicAccessOf(t *testing.T) {
	for _, tc := range []struct {
		name      string
		check     bool
		tier      string
		tierKnown bool
		want      string
	}{
		{"an exposure check on a possible tier is possible", true, PublicAccessPossible, true, PublicAccessPossibly},
		{"a possible tier alone is possible", false, PublicAccessPossible, true, PublicAccessPossibly},
		{"a confirmed tier alone is observed", false, PublicAccessConfirmed, true, PublicAccessObserved},
		{"an exposure check on a confirmed tier is observed", true, PublicAccessConfirmed, true, PublicAccessObserved},
		{"an exposure check on an unread tier is observed", true, "", false, PublicAccessObserved},
		{"an exposure check on a none tier is observed", true, PublicAccessNone, true, PublicAccessObserved},
		{"a none tier alone is neither", false, PublicAccessNone, true, ""},
		{"an unread tier alone is neither", false, PublicAccessPossible, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, PublicAccessOf(tc.check, tc.tier, tc.tierKnown))
		})
	}
}
