package asset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type countingCoverageRepo struct {
	*fakeRepo
	cov   RepoSBOMCoverage
	err   error
	reads int
}

func (r *countingCoverageRepo) RepoSBOMCoverage(context.Context) (RepoSBOMCoverage, error) {
	r.reads++
	return r.cov, r.err
}

// Enrichment asks for coverage per package finding, so a read is reused for a
// minute; a failed read is never reused, and an old read is read again.
func TestRepoSBOMCoverage_ReusesTheReadBriefly(t *testing.T) {
	repo := &countingCoverageRepo{fakeRepo: newFakeRepo(), err: errors.New("clickhouse down")}
	svc := NewService(repo)
	now := time.Now()
	svc.now = func() time.Time { return now }

	_, err := svc.RepoSBOMCoverage(t.Context())
	require.Error(t, err)
	repo.err, repo.cov = nil, RepoSBOMCoverage{Read: 4, Unread: 1}
	cov, err := svc.RepoSBOMCoverage(t.Context())
	require.NoError(t, err)
	require.Equal(t, RepoSBOMCoverage{Read: 4, Unread: 1}, cov)
	require.Equal(t, 2, repo.reads, "a failed read is not reused")

	repo.cov = RepoSBOMCoverage{Read: 5}
	cov, _ = svc.RepoSBOMCoverage(t.Context())
	require.Equal(t, RepoSBOMCoverage{Read: 4, Unread: 1}, cov)
	require.Equal(t, 2, repo.reads)

	now = now.Add(sbomCoverageTTL)
	cov, _ = svc.RepoSBOMCoverage(t.Context())
	require.Equal(t, RepoSBOMCoverage{Read: 5}, cov)
	require.Equal(t, 3, repo.reads)
}

func TestRepoSBOMCoverage_FullyRead(t *testing.T) {
	require.True(t, RepoSBOMCoverage{Read: 3, NotEnabled: 2}.FullyRead(), "a repository with no dependency graph has nothing to read")
	require.False(t, RepoSBOMCoverage{Read: 3, Unread: 1}.FullyRead())
	require.False(t, RepoSBOMCoverage{}.FullyRead(), "no repositories at all is no coverage")
}

// A deployed package's walk found every place it runs only when it is
// untruncated and, for an image, every container runtime is inventoried.
func TestRuntimeProven(t *testing.T) {
	complete := WorkloadInventory{Sources: 1}
	gap := WorkloadInventory{Sources: 1, Unread: []UnreadRuntime{{ID: "eks"}}}
	running := DeployEvidence{Lineage: true, ImageLineage: true, Running: true}
	require.True(t, RuntimeProven(running, complete))
	require.False(t, RuntimeProven(running, gap), "an uninventoried EKS cluster may run the image too")
	require.False(t, RuntimeProven(running, WorkloadInventory{}), "no inventory read")
	truncated := running
	truncated.Truncated = true
	require.False(t, RuntimeProven(truncated, complete))
	require.False(t, RuntimeProven(DeployEvidence{Lineage: true, ImageLineage: true}, complete), "an image no workload runs is not deployed")
	require.True(t, RuntimeProven(DeployEvidence{Lineage: true, Running: true}, WorkloadInventory{}), "a VM runner needs no container inventory")
	require.Equal(t, DeployDeployed, ClassifyDeploy(running, gap), "scoring still reads it deployed")
}

// Only distribution packages ship through the runtime lineage alone.
func TestRuntimeOnlyPackage(t *testing.T) {
	for purl, want := range map[string]bool{
		"pkg:apk/alpine/libcrypto3@3.3.2-r0":  true,
		"pkg:deb/debian/openssl@3.0.15-1":     true,
		"pkg:rpm/amzn/glibc@2.34-1":           true,
		"pkg:alpm/arch/zlib@1.3":              true,
		"pkg:golang/golang.org/x/net@0.17.0":  false,
		"pkg:npm/lodash@4.17.20":              false,
		"pkg:pypi/requests@2.31.0":            false,
		"apk/alpine/libcrypto3":               false,
		"pkg:apkx/alpine/libcrypto3@3.3.2-r0": false,
		"":                                    false,
	} {
		require.Equal(t, want, RuntimeOnlyPackage(purl), purl)
	}
}
