//go:build integration

package github

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGitHubPackageSyncInput(t *testing.T) {
	dir := os.Getenv("PERF_SYNC_FIXTURE_DIR")
	if dir == "" {
		t.Skip("requires mixed fixture output directory")
	}
	srv := fakeGitHubWithSBOM(t, 2, map[string][]string{"org/repo0": {"pkg:pypi/requests@2.19.0"}, "org/repo1": {"pkg:pypi/requests@2.32.0"}})
	res, err := newTestCollector(srv).Collect(t.Context(), validConfig(t))
	require.NoError(t, err)
	require.Len(t, res.Edges, 2)
	require.Equal(t, "org/repo0", res.Edges[0].SrcID)
	require.Equal(t, "depends_on", res.Edges[0].EdgeType)
	require.Equal(t, "pkg:pypi/requests@2.19.0", res.Edges[0].DstID)
	require.Equal(t, "org/repo1", res.Edges[1].SrcID)
	require.Equal(t, "pkg:pypi/requests@2.32.0", res.Edges[1].DstID)
	data, err := json.Marshal(res)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "github.json"), data, 0600))
}
