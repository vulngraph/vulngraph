//go:build integration

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

// The advisory feed and image filesystem are the two external boundaries.
// Keep the production manifest parser, OSV HTTP client and worker adapter.
func TestDeploymentFixtureImageAdvisoryMatching(t *testing.T) {
	const advisoryID = "GHSA-fixture-deployment"
	const cve = "CVE-2099-12345"
	var published atomic.Bool
	var batchCalls, detailCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []struct {
				Version string
				Package struct{ Name, Ecosystem string }
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Queries) != 1 {
			http.Error(w, "expected one package", http.StatusBadRequest)
			return
		}
		q := body.Queries[0]
		if q.Package.Name != "requests" || q.Package.Ecosystem != "PyPI" || (q.Version != "2.19.0" && q.Version != "2.32.0") {
			http.Error(w, "unexpected inventory", http.StatusBadRequest)
			return
		}
		batchCalls.Add(1)
		if published.Load() && q.Version == "2.19.0" {
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"` + advisoryID + `","modified":"2026-01-01T00:00:00Z"}]}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"results":[{"vulns":[]}]}`))
	})
	mux.HandleFunc("GET /v1/vulns/"+advisoryID, func(w http.ResponseWriter, _ *http.Request) {
		detailCalls.Add(1)
		_, _ = w.Write([]byte(`{"id":"` + advisoryID + `","aliases":["` + cve + `"],"summary":"Fixture advisory","database_specific":{"severity":"HIGH"}}`))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	adapter := imagevuln.OSVAdapter{Client: osv.NewFixtureClient(server)}
	scan := func(version, digest string, wantMatch bool) {
		t.Helper()
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests=="+version+"\n"), 0600))
		scanner := imagevuln.New(imagevuln.LocalImageSource{Root: dir}, adapter)
		result, err := scanner.ScanImage(t.Context(), digest, "fixture.invalid/service@"+digest)
		require.NoError(t, err)
		purl := "pkg:pypi/requests@" + version
		require.Len(t, result.Assets, 1)
		require.Equal(t, purl, result.Assets[0].ID)
		require.Len(t, result.Edges, 1)
		require.Equal(t, "image/"+digest, result.Edges[0].SrcID)
		require.Equal(t, purl, result.Edges[0].DstID)
		require.Equal(t, "runs_package", result.Edges[0].EdgeType)
		var matched []string
		for _, f := range result.Findings {
			if f.ResourceType == "package" {
				require.Equal(t, purl, f.ResourceID)
				matched = append(matched, f.CheckID)
			}
		}
		if wantMatch {
			require.Equal(t, []string{cve}, matched)
		} else {
			require.Empty(t, matched)
		}
	}
	vulnerable := "sha256:" + strings.Repeat("a", 64)
	scan("2.19.0", vulnerable, false)
	published.Store(true)
	scan("2.19.0", vulnerable, true)
	scan("2.32.0", "sha256:"+strings.Repeat("b", 64), false)
	require.EqualValues(t, 3, batchCalls.Load())
	require.EqualValues(t, 1, detailCalls.Load())
}
