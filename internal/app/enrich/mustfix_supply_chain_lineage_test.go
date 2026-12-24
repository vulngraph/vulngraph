package enrich

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A package whose resolved lineages found no internet path is contained only
// when every deploy path was read. The audit case: a libcrypto3 CVE on an ECS
// Fargate service with no public IP, the repository SBOMs not all read. A
// distro package ships through images and hosts only, so it is contained on
// the runtime lineage, and the reason says what it rests on. A language
// package could also ship through a repository nobody read, so it is blank,
// never contained, while the SBOMs are unread.
func TestAssessSupplyChainMustFix_ContainedNeedsEveryDeployPathRead(t *testing.T) {
	const distro = "pkg:apk/alpine/libcrypto3@3.3.2-r0"
	const lang = "pkg:golang/golang.org/x/net@0.17.0"
	unreachable := fakeReach{hops: reachNone, ok: true}
	tests := []struct {
		name       string
		purl       string
		kev        bool
		reach      ReachProvider
		sc         SupplyChainReachProvider
		wantClass  string
		wantReason string
	}{
		{"distro package, runtime lineage unreachable, SBOMs unread → contained on the runtime lineage",
			distro, false, unreachable, fakeSupplyChainReach{anyDeployed: true, sbomUnread: true}, MustFixContained, "rests on the runtime lineage"},
		{"distro package, no supply-chain provider → blank: nothing proves where it runs",
			distro, false, unreachable, nil, "", ""},
		{"distro package, deployed but a runtime uninventoried → blank",
			distro, false, unreachable, fakeSupplyChainReach{anyDeployed: true, sbomUnread: true, runtimeUnproven: true}, "", ""},
		{"distro package, runtime proof unreadable → blank",
			distro, false, unreachable, fakeSupplyChainReach{anyDeployed: true, sbomUnread: true, runtimeErr: errors.New("clickhouse down")}, "", ""},
		{"language package, every SBOM read but a runtime uninventoried → blank",
			lang, false, unreachable, fakeSupplyChainReach{anyDeployed: true, runtimeUnproven: true}, "", ""},
		{"language package, image lineage unreachable, SBOMs unread → blank",
			lang, false, unreachable, fakeSupplyChainReach{anyDeployed: true, sbomUnread: true}, "", ""},
		{"language package, coverage read failed → blank",
			lang, false, unreachable, fakeSupplyChainReach{anyDeployed: true, sbomErr: errors.New("clickhouse down")}, "", ""},
		{"language package, repository lineage only, SBOMs unread → blank",
			lang, false, nil, fakeSupplyChainReach{anyDeployed: true, sbomUnread: true}, "", ""},
		{"language package, no coverage provider → blank",
			lang, false, unreachable, nil, "", ""},
		{"language package, every SBOM read → contained",
			lang, false, unreachable, fakeSupplyChainReach{anyDeployed: true}, MustFixContained, "not internet-reachable"},
		{"KEV language package, SBOMs unread → elevated, never blank",
			lang, true, unreachable, fakeSupplyChainReach{anyDeployed: true, sbomUnread: true}, MustFixElevated, "known-exploited"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: tc.purl,
				CheckID: "CVE-2024-0001", KnownExploited: tc.kev}
			class, reason := assessSupplyChainMustFix(context.Background(), f, tc.sc, tc.reach)
			require.Equal(t, tc.wantClass, class, reason)
			if tc.wantReason == "" {
				require.Empty(t, class)
				require.True(t, strings.HasPrefix(reason, "unknown: "), "a blank class says why: %q", reason)
				return
			}
			require.True(t, strings.Contains(reason, tc.wantReason), reason)
		})
	}
}

type fakeCoverage struct {
	cov asset.RepoSBOMCoverage
	err error
}

func (f fakeCoverage) RepoSBOMCoverage(context.Context) (asset.RepoSBOMCoverage, error) {
	return f.cov, f.err
}

// No coverage reader, a failed read and a partial read never vouch for the
// repository lineage.
func TestSupplyChainExposure_RepoSBOMFullyRead(t *testing.T) {
	read, err := SupplyChainExposure{}.RepoSBOMFullyRead(t.Context())
	require.NoError(t, err)
	require.False(t, read)
	_, err = SupplyChainExposure{Coverage: fakeCoverage{err: errors.New("clickhouse down")}}.RepoSBOMFullyRead(t.Context())
	require.Error(t, err)
	read, _ = SupplyChainExposure{Coverage: fakeCoverage{cov: asset.RepoSBOMCoverage{Read: 3, Unread: 1}}}.RepoSBOMFullyRead(t.Context())
	require.False(t, read)
	read, _ = SupplyChainExposure{Coverage: fakeCoverage{cov: asset.RepoSBOMCoverage{Read: 3}}}.RepoSBOMFullyRead(t.Context())
	require.True(t, read)
}
