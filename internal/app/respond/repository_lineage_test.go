package respond

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type repositoryReads struct {
	repos, targets                   []asset.Edge
	repoErr, targetErr               error
	reposTruncated, targetsTruncated bool
	calls                            []string
	require                          *require.Assertions
}

// LineageSources answers the repository read and reports no runtime lineage:
// the package runs nowhere the graph knows of, whatever its repositories say.
func (r *repositoryReads) LineageSources(_ context.Context, ids []string, relation string, limit int) ([]asset.Edge, bool, error) {
	if relation == "runs_package" {
		return nil, false, nil
	}
	r.require.Equal([]string{"pkg:a"}, ids)
	r.require.Equal("depends_on", relation)
	r.require.Equal(maxRepos, limit)
	r.calls = append(r.calls, "sources")
	return r.repos, r.reposTruncated, r.repoErr
}

func (r *repositoryReads) LineageTargets(_ context.Context, ids []string, relation string, limit int) ([]asset.Edge, bool, error) {
	r.require.Equal([]string{"org/a", "org/b"}, ids)
	r.require.Equal("deploys_to", relation)
	r.require.Equal(maxWorkloads, limit)
	r.calls = append(r.calls, "targets")
	return r.targets, r.targetsTruncated, r.targetErr
}

func TestRepositoryDeploymentEvidence(t *testing.T) {
	repos := []asset.Edge{{SrcID: "org/b", SrcType: "github_repo"}, {SrcID: "org/a", SrcType: "github_repo"}, {SrcID: "org/a", SrcType: "github_repo"}}
	workload := asset.Edge{DstID: "prod/api", DstType: "k8s_deployment"}
	pkg := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:a"}
	blast := fakeBlastRadius{br: asset.BlastRadius{Assets: []asset.Asset{{ID: pkg.ResourceID, Type: "package"}}}}
	tests := []struct {
		name                    string
		reader                  *repositoryReads
		repoRead, workloadRead  LineageRead
		repos, workloads, calls int
		words                   []string
	}{
		{"unwired", nil, LineageUnavailable, LineageUnavailable, 0, 0, 0, []string{"unavailable"}},
		{"first read failed", &repositoryReads{repos: repos, repoErr: context.DeadlineExceeded}, LineageUnavailable, LineageUnavailable, 0, 0, 1, []string{"unavailable"}},
		{"no repositories", &repositoryReads{}, LineageComplete, LineageComplete, 0, 0, 1, []string{"No repository dependency link"}},
		{"second read failed", &repositoryReads{repos: repos, targets: []asset.Edge{workload}, targetErr: context.DeadlineExceeded}, LineageComplete, LineageUnavailable, 2, 0, 2, []string{"2 distinct repositories", "Workload deployment evidence is unavailable"}},
		{"complete empty workloads", &repositoryReads{repos: repos}, LineageComplete, LineageComplete, 2, 0, 2, []string{"No workload deployment link was found for the repositories checked"}},
		{"truncated repos empty workloads", &repositoryReads{repos: repos, reposTruncated: true}, LineageTruncated, LineageComplete, 2, 0, 2, []string{"repository lookup was truncated", "for the repositories checked"}},
		{"bounded positive", &repositoryReads{repos: repos, reposTruncated: true, targets: []asset.Edge{workload, workload}, targetsTruncated: true}, LineageTruncated, LineageTruncated, 2, 1, 2, []string{"repository lookup was truncated", "workload lookup was truncated", "1 distinct workload", "Runtime package presence needs separate evidence"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// A dependency source must never become the deploying owner/fix location.
			s := NewReadService(blast, nil, fakeLineage{edges: repos})
			if tc.reader != nil {
				tc.reader.require = require.New(t)
				s.WithRepositoryLineage(tc.reader)
			}
			pack, err := s.Context(t.Context(), pkg)
			require.NoError(t, err)
			sc := pack.SupplyChain
			require.NotNil(t, sc)
			require.Equal(t, tc.repoRead, sc.RepoRead)
			require.Equal(t, tc.workloadRead, sc.WorkloadRead)
			require.Len(t, sc.RepoIDs, tc.repos)
			require.Len(t, sc.Workloads, tc.workloads)
			require.Empty(t, pack.Provenance.SourceRepo)
			require.NotEqual(t, FixSourceRepo, pack.Impact.FixLocation.Kind)
			if tc.reader != nil {
				require.Len(t, tc.reader.calls, tc.calls)
			}
			for _, word := range tc.words {
				require.Contains(t, sc.Summary(), word)
			}
			if sc.WorkloadRead == LineageUnavailable {
				require.NotContains(t, sc.Summary(), "No workload")
			}
			require.NotContains(t, sc.Summary(), "unused")
		})
	}
}

func TestRepositoryDeploymentFingerprint(t *testing.T) {
	first := ContextPack{SupplyChain: &SupplyChainPath{RepoIDs: []string{"a", "b"}, RepoRead: LineageComplete, WorkloadRead: LineageComplete}}
	base := first.fingerprintExtra()
	first.SupplyChain.RepoIDs = []string{"b", "a"}
	require.Equal(t, base, first.fingerprintExtra())
	first.SupplyChain.WorkloadRead = LineageUnavailable
	require.NotEqual(t, base, first.fingerprintExtra())
	first.SupplyChain.WorkloadRead = LineageComplete
	first.SupplyChain.RepoRead = LineageTruncated
	require.NotEqual(t, base, first.fingerprintExtra())
	first.SupplyChain.RepoRead = LineageComplete
	first.SupplyChain.Workloads = []WorkloadSummary{{ID: "prod", Type: "lambda_function"}}
	positive := first.fingerprintExtra()
	require.NotEqual(t, base, positive)
	first.SupplyChain.Workloads[0].ID = "dev"
	require.NotEqual(t, positive, first.fingerprintExtra())
}
