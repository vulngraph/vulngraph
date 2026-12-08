package upstream

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/checks/benchmarks"
	"github.com/vulngraph/vulngraph/internal/checks/frameworks"
)

func TestProwlerCompatibilityFilenameKeepsPinnedControlIDsAndCheckLinks(t *testing.T) {
	for _, tc := range []struct {
		benchmark, provider, name, fileVersion, pin, newer string
	}{
		{"cis-aws-foundations", "aws", "CIS Amazon Web Services Foundations Benchmark", "7.0", "7.0.0", "7.1.0"},
		{"cis-kubernetes", "kubernetes", "CIS Kubernetes Benchmark", "2.0.1", "2.0.1", "2.1.0"},
		{"cis-gcp-foundation", "gcp", "CIS Google Cloud Platform Foundation Benchmark", "5.0", "5.0.0", "5.0.1"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			file := "cis_" + tc.fileVersion + "_" + tc.provider + ".json"
			path := ProwlerFilePath(tc.provider, file)
			archive := "prowler/" + ProwlerPre554 + "/" + tc.provider + "/" + file
			bm := benchmarks.Benchmark{ID: tc.benchmark, Version: tc.pin, Controls: []benchmarks.Control{{ID: "1.1"}}}
			bs := []benchmarks.Benchmark{bm}
			mapping := func(edition string, rows ...ProwlerRequirement) *fstest.MapFile {
				return jsonFile(t, ProwlerFramework{Name: tc.name + " v" + edition, Version: tc.fileVersion, Requirements: rows})
			}
			old := mapping(tc.pin, ProwlerRequirement{ID: "1.1", Checks: []string{"pinned_check"}})
			mem := fstest.MapFS{
				ProwlerIndexPath(tc.provider):           jsonFile(t, []map[string]string{{"name": file}}),
				PathKubeBenchIndex:                      jsonFile(t, []map[string]string{{"name": "cis-1.10"}}),
				ProwlerFilePath("aws", prowlerFSBPFile): prowlerFile(t, preq{ID: "IAM.1"}),
				path:                                    mapping(tc.newer, ProwlerRequirement{ID: "1.1", Checks: []string{"new_meaning"}}, ProwlerRequirement{ID: "2.1"}),
			}
			want, err := Wanted(mem, bs, false)
			require.NoError(t, err)
			require.Contains(t, want, archive)
			_, err = Observe(mem, bs)
			require.ErrorContains(t, err, archive)

			// A mismatched archive cannot silently relabel a newer edition.
			mem[archive] = mem[path]
			_, err = Observe(mem, bs)
			require.ErrorContains(t, err, "expected archived CIS "+tc.pin)
			mem[archive] = old

			obs, err := Observe(mem, bs)
			require.NoError(t, err)
			require.Len(t, obs, 1)
			require.True(t, obs[0].Exact)
			require.Equal(t, tc.fileVersion, obs[0].SourceVersion)
			require.Equal(t, tc.newer, obs[0].Latest)
			require.Contains(t, obs[0].Source, ProwlerPre554)
			require.Equal(t, []string{"1.1"}, obs[0].IDs())
			report := reportFor(t, Diff(bs, obs, snapshotsOf(obs), nil, "2026-12-08"), tc.benchmark)
			require.True(t, report.NewerVersion)
			require.True(t, report.Drift)
			require.False(t, report.SnapshotStale)
			require.Empty(t, report.Added)
			require.Empty(t, report.Removed)

			index, err := prowlerCheckRefs(mem, bs, frameworks.NewIndex(bs))
			require.NoError(t, err)
			require.Equal(t, []string{tc.benchmark + "/1.1"}, index[tc.provider]["pinned_check"])
			require.NotContains(t, index[tc.provider], "new_meaning")

			// Once the matrix adopts the new edition, the same compatibility
			// filename now supplies that edition directly.
			bs[0].Version = tc.newer
			delete(mem, archive)
			obs, err = Observe(mem, bs)
			require.NoError(t, err)
			require.True(t, obs[0].Exact)
			require.Equal(t, tc.newer, obs[0].SourceVersion)
			index, err = prowlerCheckRefs(mem, bs, frameworks.NewIndex(bs))
			require.NoError(t, err)
			require.Equal(t, []string{tc.benchmark + "/1.1"}, index[tc.provider]["new_meaning"])
		})
	}
}

func TestProwlerUnknownRetiredEditionFails(t *testing.T) {
	file := "cis_6.0_azure.json"
	mem := fstest.MapFS{ProwlerFilePath("azure", file): jsonFile(t, ProwlerFramework{
		Name: "CIS Microsoft Azure Foundations Benchmark v6.1.0", Version: "6.0", Requirements: []ProwlerRequirement{{ID: "1.1"}},
	})}
	_, err := loadCISMapping(mem, "azure", file, "6.0", "6.0.0")
	require.ErrorContains(t, err, "no verified mapping")
}
