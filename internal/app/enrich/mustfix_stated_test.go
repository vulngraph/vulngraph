package enrich

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func TestStatedReason(t *testing.T) {
	tests := []struct {
		name, class, reason, want string
	}{
		{"blank with no reason says why", "", "", unknownNoEvidence},
		{"blank with its own reason keeps it", "", unknownDeploymentDetail, unknownDeploymentDetail},
		{"a class keeps its reason", MustFixElevated, kevDeployUnknownDetail, kevDeployUnknownDetail},
		{"a class with no reason is left as it is", MustFixRoutine, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, statedReason(tc.class, tc.reason))
		})
	}
}

// An unknown reason never reads as reach evidence, to ReachabilityEvidenced or
// to a free-text search for "internet".
func TestUnknownReasonsAreNotReachEvidence(t *testing.T) {
	for _, r := range []string{unknownNoResource, unknownNoEvidence, unknownDeploymentDetail, unknownLineageTruncated, unknownLineageUnread,
		unknownLineageUnavailable, unknownRuntimeUnread, unknownRuntimeIncomplete, unknownRepoLineageUnread,
		unknownThreatBelowFloor} {
		require.NotContains(t, strings.ToLower(r), "internet", r)
		require.False(t, ReachabilityEvidenced(MustFixElevated, r), r)
		require.True(t, strings.HasPrefix(r, "unknown: "), r)
	}
}

// No supply-chain branch leaves a blank class without saying why.
func TestAssessMustFix_BlankClassAlwaysSaysWhy(t *testing.T) {
	pkg := func(id string) finding.Finding {
		return finding.Finding{Source: "supply_chain", Type: "vulnerable_dependency", ResourceType: "package", ResourceID: id, CheckID: "CVE-2026-0001"}
	}
	tests := []struct {
		name string
		f    finding.Finding
		sc   SupplyChainReachProvider
	}{
		{"no resource", finding.Finding{Source: "cspm", CheckID: "x"}, nil},
		{"package with no lineage provider", pkg("pkg:deb/debian/libc6@2.36-9"), nil},
		{"package nothing deploys", pkg("pkg:npm/lodash@4.17.20"), fakeSupplyChainReach{}},
		{"package whose runtime lineage is incomplete", pkg("pkg:deb/debian/libc6@2.36-9"), fakeSupplyChainReach{anyDeployed: true, runtimeUnproven: true}},
		{"language package with SBOMs unread", pkg("pkg:npm/lodash@4.17.20"), fakeSupplyChainReach{anyDeployed: true, sbomUnread: true}},
		{"package whose walk was truncated", pkg("pkg:npm/lodash@4.17.20"), fakeSupplyChainReach{anyDeployed: true, truncated: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			class, reason := assessMustFix(context.Background(), tc.f, asset.Asset{}, nil, nil, tc.sc, nil, nil, time.Now())
			if class == "" {
				require.True(t, strings.HasPrefix(reason, "unknown: "), "a blank class says why: %q", reason)
			}
		})
	}
}
