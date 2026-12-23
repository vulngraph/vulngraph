//go:build integration

package jobs

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

// Both producers query the same two records. Text is chosen from advisory A,
// but any upgrade target must also be supported by advisory B.
func TestMergedOSVRemediationBothProducers(t *testing.T) {
	const base = `[{"package":{"ecosystem":"npm","name":"lib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]`
	const conflict = `[{"package":{"ecosystem":"npm","name":"lib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"3.0.0"}]}]}]`
	for _, tc := range []struct{ name, second, want string }{
		{"same", base, "2.0.0"},
		{"conflict", conflict, ""},
		{"missing", "[]", ""},
	} {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reverse=%t", tc.name, reverse), func(t *testing.T) {
				first, last := "A", "B"
				if reverse {
					first, last = last, first
				}
				mux := http.NewServeMux()
				mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, _ *http.Request) {
					fmt.Fprintf(w, `{"results":[{"vulns":[{"id":%q},{"id":%q}]}]}`, first, last)
				})
				mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
					id := r.PathValue("id")
					affected := base
					if id == "B" {
						affected = tc.second
					}
					fmt.Fprintf(w, `{"id":%q,"aliases":["CVE-2099-1111"],"affected":%s}`, id, affected)
				})
				srv := httptest.NewServer(mux)
				defer srv.Close()
				client := osv.NewFixtureClient(srv)
				p := osv.Package{Ecosystem: "npm", Name: "lib", Version: "1.0.0"}
				records, incomplete, err := client.Query(t.Context(), []osv.Package{p})
				require.NoError(t, err)
				require.Empty(t, incomplete)
				hits := osv.Hits(p, records[p])
				require.Len(t, hits, 1)
				require.Equal(t, []string{"A", "B"}, hits[0].Advisories)
				finding := supplyChainFinding(p, "pkg:npm/lib@1.0.0", "lib", hits[0], time.Now())
				require.Equal(t, tc.want, finding.Metadata["fixed_version"])
				if tc.want == "" {
					require.NotContains(t, finding.Metadata, "fixed_package")
					assert.NotContains(t, finding.Remediation, "2.0.0")
					assert.NotContains(t, finding.Remediation, "3.0.0")
				} else {
					require.Equal(t, p.Name, finding.Metadata["fixed_package"])
					require.Contains(t, finding.Remediation, tc.want)
				}
				ip := imagevuln.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}
				result, err := (imagevuln.OSVAdapter{Client: client}).VulnsFor(t.Context(), []imagevuln.Package{ip})
				require.NoError(t, err)
				require.Len(t, result[ip], 1)
				require.Equal(t, tc.want, result[ip][0].FixedVersion)
			})
		}
	}
}
