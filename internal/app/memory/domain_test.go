package memory

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReasonFor(t *testing.T) {
	tests := []struct {
		band        Band
		anyOutcomes bool
		want        ConfidenceReason
	}{
		{BandInsufficient, false, ReasonColdStart},
		{BandInsufficient, true, ReasonThinHistory},
		{BandLow, true, ReasonMeasured},
		{BandMedium, true, ReasonMeasured},
		{BandHigh, true, ReasonMeasured},
		{"", false, ReasonUnknown},
		{"", true, ReasonUnknown},
		{"surprising", true, ReasonUnknown},
	}
	for _, tc := range tests {
		require.Equal(t, tc.want, ReasonFor(tc.band, tc.anyOutcomes), "%q any=%v", tc.band, tc.anyOutcomes)
	}
}

// The ledger's own assessments: an empty ledger is a cold start, a thin one
// is not, and enough evidence is measured.
func TestConfidenceReasonFromComputedConfidence(t *testing.T) {
	require.Equal(t, ReasonColdStart, computeConfidence(nil, now).Reason())
	require.Equal(t, ReasonThinHistory, computeConfidence(outcomes(2, false, now), now).Reason())
	require.Equal(t, ReasonMeasured, computeConfidence(outcomes(5, true, now), now).Reason())
}
