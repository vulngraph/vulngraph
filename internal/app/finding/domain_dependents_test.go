package finding

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A stored dependents count is a measurement only when enrich stored a
// verdict for it; every other count is unknown, never "nothing depends on it".
func TestDependentsKnown(t *testing.T) {
	cases := []struct {
		name         string
		read         string
		known, floor bool
	}{
		{"exact", DependentsReadExact, true, false},
		{"floor", DependentsReadFloor, true, true},
		{"unmeasured, or enriched before the verdict was stored", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := Finding{Dependents: 3, DependentsRead: tc.read}
			assert.Equal(t, tc.known, f.DependentsKnown())
			assert.Equal(t, tc.floor, f.DependentsLowerBound())
			assert.Equal(t, tc.known, f.KnownDependents() != nil)
			assert.Equal(t, tc.read, DependentsReadOf(tc.known, tc.floor), "the stored form round-trips")
		})
	}
	assert.Empty(t, DependentsReadOf(false, true), "an unknown count is never a floor")
}
