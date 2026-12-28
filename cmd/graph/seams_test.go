package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// The seams the invariant suite swaps default to the production wiring: no
// collector override, no image source override, the real OSV client and the
// real AWS Organizations discoverer.
func TestSeamsDefaultToProduction(t *testing.T) {
	require.Nil(t, overrideCollectors)
	require.Nil(t, imageSourceOverride)
	require.Equal(t, reflect.ValueOf(osv.NewClient).Pointer(), reflect.ValueOf(newOSVClient).Pointer())
	require.Equal(t, reflect.ValueOf(defaultOrgDiscoverer).Pointer(), reflect.ValueOf(newOrgDiscoverer).Pointer())
	require.Equal(t, reflect.ValueOf(worklimit.NewContainer).Pointer(), reflect.ValueOf(newWorkerCapacity).Pointer())
	require.IsType(t, awsOrgDiscoverer{}, newOrgDiscoverer())
}

// Only the invariant suite's integration tests assign a seam; production code
// reads them.
func TestOnlyTheInvariantSuiteAssignsSeams(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, f := range files {
		if f == "seams.go" || strings.HasPrefix(f, "invariants_") || f == "seams_test.go" {
			continue
		}
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		for _, seam := range []string{"overrideCollectors", "newOSVClient", "newOrgDiscoverer", "imageSourceOverride", "newWorkerCapacity"} {
			require.NotRegexpf(t, `\b`+seam+`\s*=[^=]`, string(src), "%s assigns the seam %s", f, seam)
		}
	}
}
