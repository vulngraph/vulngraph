package respond

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type repositoryReads struct {
	repos, targets                   []asset.Edge
	repoErr, targetErr               error
	reposTruncated, targetsTruncated bool
	coverage                         *asset.RepoSBOMCoverage
	coverageErr                      error
	coverageCalls                    int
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

// RepoSBOMCoverage answers with every repository read unless a test sets coverage.
func (r *repositoryReads) RepoSBOMCoverage(context.Context) (asset.RepoSBOMCoverage, error) {
	r.coverageCalls++
	if r.coverageErr != nil {
		return asset.RepoSBOMCoverage{}, r.coverageErr
	}
	if r.coverage != nil {
		return *r.coverage, nil
	}
	return asset.RepoSBOMCoverage{Read: 10}, nil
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
		// An SBOM that was not read cannot say a repository does not depend on the package.
		{"no repositories and some SBOMs unread", &repositoryReads{coverage: &asset.RepoSBOMCoverage{Read: 8, Unread: 2}}, LineageUnknown, LineageComplete, 0, 0, 1, []string{"unknown rather than clean", "Only 8 of 10 repository SBOMs were read"}},
		{"no repositories and no SBOM read at all", &repositoryReads{coverage: &asset.RepoSBOMCoverage{Unread: 950}}, LineageUnknown, LineageComplete, 0, 0, 1, []string{"unknown rather than clean", "No repository SBOM has been read"}},
		{"no repositories and no repositories exist", &repositoryReads{coverage: &asset.RepoSBOMCoverage{}}, LineageUnknown, LineageComplete, 0, 0, 1, []string{"unknown rather than clean", "No repository SBOM has been read"}},
		{"no repositories and coverage unreadable", &repositoryReads{coverageErr: context.DeadlineExceeded}, LineageUnknown, LineageComplete, 0, 0, 1, []string{"unknown rather than clean", "coverage could not be read"}},
		{"repositories found and some SBOMs unread", &repositoryReads{repos: repos, coverage: &asset.RepoSBOMCoverage{Read: 8, Unread: 2}}, LineageUnknown, LineageComplete, 2, 0, 2, []string{"2 distinct repositories", "Only 8 of 10 repository SBOMs were read"}},
		// A repository without a dependency graph can never be read: it is not waiting, and it is not clean.
		{"no repositories and some have no dependency graph", &repositoryReads{coverage: &asset.RepoSBOMCoverage{Read: 8, NotEnabled: 2}}, LineageComplete, LineageComplete, 0, 0, 1, []string{"among the repositories whose SBOM was read", "2 repositories have no dependency graph and are not covered"}},
		{"repositories found and one has no dependency graph", &repositoryReads{repos: repos, coverage: &asset.RepoSBOMCoverage{Read: 8, NotEnabled: 1}}, LineageComplete, LineageComplete, 2, 0, 2, []string{"2 distinct repositories", "1 repository has no dependency graph and is not covered"}},
		{"unread and not enabled together", &repositoryReads{coverage: &asset.RepoSBOMCoverage{Read: 8, Unread: 2, NotEnabled: 3}}, LineageUnknown, LineageComplete, 0, 0, 1, []string{"Only 8 of 10 repository SBOMs were read", "3 repositories have no dependency graph"}},
		{"truncated stays truncated when SBOMs are unread", &repositoryReads{repos: repos, reposTruncated: true, coverage: &asset.RepoSBOMCoverage{Read: 8, Unread: 2}}, LineageTruncated, LineageComplete, 2, 0, 2, []string{"repository lookup was truncated"}},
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
			if sc.RepoRead == LineageUnknown {
				require.NotContains(t, sc.Summary(), "was found for this package in the graph", "an unread estate cannot report a clean absence")
			}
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

// A truncated lookup is not a complete answer whatever the coverage, so the
// coverage read is not spent on it.
func TestRepositoryLineageSkipsTheCoverageReadWhenTruncated(t *testing.T) {
	pkg := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:a"}
	blast := fakeBlastRadius{br: asset.BlastRadius{Assets: []asset.Asset{{ID: pkg.ResourceID, Type: "package"}}}}
	reader := &repositoryReads{repos: []asset.Edge{{SrcID: "org/a", SrcType: "github_repo"}, {SrcID: "org/b", SrcType: "github_repo"}}, reposTruncated: true, require: require.New(t)}
	pack, err := NewReadService(blast, nil, fakeLineage{}).WithRepositoryLineage(reader).Context(t.Context(), pkg)
	require.NoError(t, err)
	require.Equal(t, LineageTruncated, pack.SupplyChain.RepoRead)
	require.Zero(t, reader.coverageCalls)
}

// RepoRead is shared by every supply-chain finding. One repository whose SBOM is
// deferred for a sweep must not send each of them back to the LLM; coverage that
// is materially worse, or unreadable, must.
func TestSupplyChainFingerprintIgnoresOneDeferredRepository(t *testing.T) {
	pack := func(read LineageRead, cov asset.RepoSBOMCoverage, known bool) ContextPack {
		return ContextPack{SupplyChain: &SupplyChainPath{RepoIDs: []string{"org/a"}, RepoRead: read, WorkloadRead: LineageComplete, SBOM: cov, SBOMKnown: known}}
	}
	complete := pack(LineageComplete, asset.RepoSBOMCoverage{Read: 950}, true)
	oneDeferred := pack(LineageUnknown, asset.RepoSBOMCoverage{Read: 949, Unread: 1}, true)
	twoDeferred := pack(LineageUnknown, asset.RepoSBOMCoverage{Read: 948, Unread: 2}, true)
	require.Equal(t, complete.fingerprintExtra(), oneDeferred.fingerprintExtra(), "one deferral is the same bucket")
	require.Equal(t, oneDeferred.fingerprintExtra(), twoDeferred.fingerprintExtra())

	mostlyUnread := pack(LineageUnknown, asset.RepoSBOMCoverage{Read: 800, Unread: 150}, true)
	require.NotEqual(t, complete.fingerprintExtra(), mostlyUnread.fingerprintExtra())
	nothingRead := pack(LineageUnknown, asset.RepoSBOMCoverage{Unread: 950}, true)
	require.NotEqual(t, complete.fingerprintExtra(), nothingRead.fingerprintExtra())
	unreadable := pack(LineageUnknown, asset.RepoSBOMCoverage{}, false)
	require.NotEqual(t, complete.fingerprintExtra(), unreadable.fingerprintExtra())

	// A repository turning its dependency graph off adds a sentence to the
	// narrative, so it must reach the fingerprint too.
	dependencyGraphOff := pack(LineageComplete, asset.RepoSBOMCoverage{Read: 950, NotEnabled: 1}, true)
	require.NotEqual(t, complete.fingerprintExtra(), dependencyGraphOff.fingerprintExtra())
}

func TestFingerprintRepoRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cov   asset.RepoSBOMCoverage
		known bool
		want  LineageRead
	}{
		{"exactly one in ten unread", asset.RepoSBOMCoverage{Read: 9, Unread: 1}, true, LineageComplete},
		{"more than one in ten unread", asset.RepoSBOMCoverage{Read: 8, Unread: 2}, true, LineageUnknown},
		{"no coverage at all, every repository without a dependency graph", asset.RepoSBOMCoverage{NotEnabled: 5}, true, LineageUnknown},
		{"coverage unreadable", asset.RepoSBOMCoverage{}, false, LineageUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &SupplyChainPath{RepoRead: LineageUnknown, SBOM: tc.cov, SBOMKnown: tc.known}
			require.Equal(t, tc.want, p.fingerprintRepoRead())
		})
	}
}

// The same tolerance holds through the real context build: exposure rolled up
// from the package's workloads is honestly unknown while an SBOM is unread, but
// the fingerprint judges it with the tolerant repository read, so one deferred
// repository does not re-reason the finding through its exposure either.
func TestSupplyChainExposureFingerprintIgnoresOneDeferredRepository(t *testing.T) {
	pkg := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:a"}
	blast := fakeBlastRadius{br: asset.BlastRadius{Assets: []asset.Asset{{ID: pkg.ResourceID, Type: "package"}}}}
	build := func(cov asset.RepoSBOMCoverage, exposure fakeLineage) ContextPack {
		reader := &repositoryReads{
			repos:    []asset.Edge{{SrcID: "org/a", SrcType: "github_repo"}, {SrcID: "org/b", SrcType: "github_repo"}},
			targets:  []asset.Edge{{DstID: "prod/api", DstType: "k8s_deployment"}},
			coverage: &cov, require: require.New(t),
		}
		pack, err := NewReadService(blast, nil, exposure).WithRepositoryLineage(reader).Context(t.Context(), pkg)
		require.NoError(t, err)
		return pack
	}
	oneDeferredCov, mostlyUnreadCov := asset.RepoSBOMCoverage{Read: 949, Unread: 1}, asset.RepoSBOMCoverage{Read: 800, Unread: 150}
	complete := build(asset.RepoSBOMCoverage{Read: 950}, fakeLineage{})
	oneDeferred := build(oneDeferredCov, fakeLineage{})
	mostlyUnread := build(mostlyUnreadCov, fakeLineage{})

	require.True(t, complete.Exposure.EdgeKnown)
	require.False(t, oneDeferred.Exposure.EdgeKnown, "the displayed exposure stays unknown while any SBOM is unread")
	require.Equal(t, complete.fingerprintExtra(), oneDeferred.fingerprintExtra())
	require.NotEqual(t, complete.fingerprintExtra(), mostlyUnread.fingerprintExtra())
	require.Contains(t, mostlyUnread.fingerprintExtra(), "exp:edge:unknown")

	// The tolerance excuses a deferred SBOM, never a failed exposure read.
	readFailed := build(oneDeferredCov, fakeLineage{outErr: errors.New("clickhouse: timeout")})
	require.Contains(t, readFailed.fingerprintExtra(), "exp:edge:unknown", "a failed exposure read is never fingerprinted as clean")
	// Positive exposure evidence is known whatever the coverage.
	possible := build(mostlyUnreadCov, fakeLineage{out: exposureOf(asset.PublicAccessPossible)})
	require.Contains(t, possible.fingerprintExtra(), "exp:edge:possible")
	require.NotContains(t, possible.fingerprintExtra(), "exp:edge:unknown")
	confirmed := build(mostlyUnreadCov, fakeLineage{out: exposureOf(asset.PublicAccessConfirmed)})
	require.NotContains(t, confirmed.fingerprintExtra(), "exp:edge:unknown")
	require.Contains(t, complete.SupplyChain.Summary(), "deployed (through a repository deployment link; no runtime evidence)",
		"a repository deployment is not a count of runtime workloads")
}
