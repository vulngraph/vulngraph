package correlate

import (
	"testing"

	"github.com/vulngraph/vulngraph/internal/testutil/readownwrites"
)

// PartialCorrelate runs right after an ingest and treats an empty seed read as
// "nothing to do", so the seed and view reads must see the just-written rows.
func TestPartialCorrelateReadsAreConsistent(t *testing.T) {
	for _, tc := range []struct{ file, fn string }{
		{"repo.go", "loadSeedPage"},
		{"repo.go", "LoadViewForTypes"},
		{"repo_staged.go", "stageSource"},
	} {
		readownwrites.RequireCalled(t, tc.file, tc.fn)
	}
}
