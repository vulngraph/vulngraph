package checks

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// acm-cert-expiring-soon is graded on use: an expired certificate nothing is
// attached to is a cleanup item, and one whose attachments were never read
// keeps the full severity.
func TestACMCertExpiringSoon_GradedOnUse(t *testing.T) {
	tests := []struct {
		name  string
		inUse string
		want  finding.Severity
	}{
		{"attached", "true", finding.SeverityHigh},
		{"unattached", "false", finding.SeverityLow},
		{"attachments unread", "", finding.SeverityHigh},
	}
	for _, tt := range tests {
		md := map[string]string{"days_until_expiry": "-40", "expiring_soon": "true"}
		if tt.inUse != "" {
			md["in_use"] = tt.inUse
		}
		a := awsSvcAsset("acm_certificate", md)
		require.True(t, acmCertExpiringSoon.Violates(a), tt.name)
		require.Equal(t, tt.want, acmCertExpiringSoon.SeverityFor(a), tt.name)
	}
}
