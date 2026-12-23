package asset

import (
	"testing"

	"github.com/vulngraph/vulngraph/internal/testutil/readownwrites"
)

// The graph worker skips a rebuild when the digest of these reads matches the
// last load, and RetireAssets resolves findings from its last-seen read. On a
// multi-replica ClickHouse a stale answer to either is a wrong decision.
func TestDecisionReadsAreConsistent(t *testing.T) {
	for _, tc := range []struct{ file, fn string }{
		{"repo.go", "ListAllForSync"},
		{"repo.go", "AllEdgesForSync"},
		{"repo_package_risk.go", "PackageRiskByRunner"},
		{"repo_retirement.go", "RetireAssets"},
	} {
		readownwrites.RequireCalled(t, tc.file, tc.fn)
	}
}
