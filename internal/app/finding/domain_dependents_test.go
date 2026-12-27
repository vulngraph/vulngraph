package finding

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A stored dependents count of 0 is a measurement only when enrichment read
// it in full and the graph models the type's dependents; every other 0 is
// unknown, never "nothing depends on it".
func TestDependentsKnown(t *testing.T) {
	cases := []struct {
		name         string
		f            Finding
		known, floor bool
	}{
		{"modelled type, read", Finding{ResourceType: "iam_role", SafetyClass: "risky", Dependents: 0}, true, false},
		{"modelled type, read failed (no class)", Finding{ResourceType: "iam_role", SafetyClass: "", Dependents: 0}, false, false},
		{"unmodelled type", Finding{ResourceType: "s3_bucket", SafetyClass: "caution", Dependents: 0}, false, false},
		{"partly modelled, none found", Finding{ResourceType: "security_group", SafetyClass: "caution", Dependents: 0}, false, false},
		{"partly modelled, some found", Finding{ResourceType: "security_group", SafetyClass: "risky", Dependents: 3}, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.known, tc.f.DependentsKnown())
			assert.Equal(t, tc.floor, tc.f.DependentsLowerBound())
		})
	}
}
