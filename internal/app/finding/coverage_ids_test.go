package finding_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// The rollup recognises an image's coverage findings by check id; the ids must
// be the scanner's, or a partly scanned image would read clean again.
func TestCoverageCheckIDsMatchTheScanner(t *testing.T) {
	const digest = "sha256:abc"
	require.Equal(t,
		imagevuln.LanguageCoverageFindingID(digest),
		dbutil.DeterministicID(finding.LanguageCoverageCheckID, "image/"+digest))
	require.Equal(t,
		imagevuln.OSCoverageFindingID(digest),
		dbutil.DeterministicID(finding.OSCoverageCheckID, "image/"+digest))
}
