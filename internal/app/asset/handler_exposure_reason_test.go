package asset

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// An unknown exposure tier carries why it is unknown, so a row rewritten since
// the last sweep never reads as a failed read; a graded tier carries none.
func TestNewDetailResponse_UnknownExposureSaysWhy(t *testing.T) {
	a := Asset{ID: "sg-1", Type: "security_group"}
	cases := []struct {
		tier string
		why  ExposureUnknown
		want string
	}{
		{ExposureTierUnknown, ExposureUnknownRewritten, "rewritten"},
		{ExposureTierUnknown, ExposureUnknownNotEvaluated, "not_evaluated"},
		{ExposureTierUnknown, "", "read_failed"},
		{PublicAccessNone, "", ""},
		{PublicAccessConfirmed, "", ""},
	}
	for _, tc := range cases {
		got := NewDetailResponse(a, AssetRisk{}, false, nil, tc.tier, tc.why)
		assert.Equal(t, tc.tier, got.ExposureTier)
		assert.Equal(t, tc.want, got.ExposureUnknownReason, "%s/%s", tc.tier, tc.why)
	}
}
