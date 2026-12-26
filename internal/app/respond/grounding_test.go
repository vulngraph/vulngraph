package respond

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func TestGroundingConcerns(t *testing.T) {
	pack := ContextPack{
		Finding: finding.Finding{ResourceID: "i-0aaaa1111bbbb2222"},
		Blast: BlastSummary{
			TopReachable: []AssetRef{{ID: "sg-0ccc3333dddd4444", Name: "web-sg"}},
			CanAssume:    []string{"i-0aaaa1111bbbb2222 -> arn:aws:iam::123456789012:role/admin"},
		},
		Identity:    &IdentityLinks{ExecutesAsID: "arn:aws:iam::123456789012:role/exec"},
		SupplyChain: &SupplyChainPath{Workloads: []WorkloadSummary{{ID: "vpc-0eeee5555ffff6666", Type: "vpc"}}},
	}

	tests := []struct {
		name        string
		plan        Plan
		wantConcern bool
	}{
		{
			name: "cites only shown IDs — grounded",
			plan: Plan{Summary: "isolate i-0aaaa1111bbbb2222",
				Rationale: "it can assume arn:aws:iam::123456789012:role/admin via sg-0ccc3333dddd4444"},
			wantConcern: false,
		},
		{
			name:        "cites an unseen instance ID — ungrounded",
			plan:        Plan{Summary: "observe", Rationale: "the compromised host i-0deadbeef1234567 reaches the internet"},
			wantConcern: true,
		},
		{
			name:        "cites an unseen ARN — ungrounded",
			plan:        Plan{Summary: "modify", Rationale: "escalates to arn:aws:iam::999999999999:role/superuser"},
			wantConcern: true,
		},
		{
			name:        "prose with no infra IDs — grounded",
			plan:        Plan{Summary: "observe", Rationale: "isolated, unprivileged, small blast radius — no meaningful risk"},
			wantConcern: false,
		},
		{
			name:        "workload ID shown in supply chain — grounded",
			plan:        Plan{Summary: "remediate", Rationale: "deployed into vpc-0eeee5555ffff6666"},
			wantConcern: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := groundingConcerns(tt.plan, pack)
			if tt.wantConcern {
				require.NotEmpty(t, got)
			} else {
				require.Empty(t, got)
			}
		})
	}
}

// A rationale may not state as measured what the context left unmeasured: a
// zero blast radius beside an unmeasured walk, or an unprivileged identity
// whose tier is not standard. Saying it is unmeasured, or a claim the context
// supports, is no concern.
func TestGroundingConcerns_UnmeasuredClaims(t *testing.T) {
	unmeasured := ContextPack{Blast: BlastSummary{Known: false, UnmeasuredReason: "the graph does not walk package"}}
	measured := ContextPack{Blast: BlastSummary{Known: true}}
	floor := ContextPack{Blast: BlastSummary{Known: true, LowerBound: "sts:AssumeRole grants are not modelled"}}
	depsUnknown := ContextPack{Blast: BlastSummary{Known: true}, Impact: ImpactAssessment{DependentsUnknownReason: "DNS outside the connected zones"}}
	depsFloor := ContextPack{Blast: BlastSummary{Known: true}, Impact: ImpactAssessment{Dependents: 1, DependentsKnown: true, DependentsLowerBound: true}}
	depsZero := ContextPack{Blast: BlastSummary{Known: true}, Impact: ImpactAssessment{DependentsKnown: true}}
	role := func(tier string) ContextPack {
		return ContextPack{Blast: BlastSummary{Known: true}, PrivilegeTier: tier}
	}
	tests := []struct {
		name      string
		pack      ContextPack
		rationale string
		want      bool
	}{
		{"measured zero beside an unmeasured walk", unmeasured, "Observe: a measured zero blast radius and no exposure.", true},
		{"zero blast radius beside an unmeasured walk", unmeasured, "Zero blast radius, so observe.", true},
		{"blast radius of 0 beside an unmeasured walk", unmeasured, "The blast radius is 0.", true},
		{"unmeasured said as unmeasured", unmeasured, "The blast radius is unmeasured, so a person should size it.", false},
		{"measured zero beside a measured walk", measured, "Observe: a measured zero blast radius.", false},
		{"not privileged with an unknown tier", role(PrivilegeUnknown), "The graph shows the role is not privileged.", true},
		{"unprivileged with a high tier", role("high"), "An unprivileged role.", true},
		{"not privileged with the standard tier", role("standard"), "The role is not privileged (tier standard).", false},
		{"privilege unknown said as unknown", role(PrivilegeUnknown), "The role's privilege is unknown; verify its policies.", false},
		{"not an identity", role(""), "The bucket is not privileged.", false},
		{"limited damage beside a floor", floor, "The damage potential is limited, so observe.", true},
		{"zero blast radius beside a floor", floor, "Zero blast radius, so observe.", true},
		{"reaches nothing beside a floor", floor, "The role reaches nothing else.", true},
		{"floor said as a floor", floor, "The blast radius is at least 0: its S3 and assume grants are not modelled.", false},
		{"limited damage beside a measured walk", measured, "The damage potential is limited.", false},
		{"limited blast radius beside a floor", floor, "A limited blast radius, so observe.", true},
		{"minimal impact of the change beside a floor", floor, "Tagging the role has minimal impact on running workloads.", false},
		{"nothing depends beside unknown dependents", depsUnknown, "Nothing depends on it (0 dependents), so tightening it carries low disruption risk.", true},
		{"no dependents beside unknown dependents", depsUnknown, "It has no dependents.", true},
		{"no other assets depend beside a floor", depsFloor, "No other assets depend on it.", true},
		{"zero dependencies beside a floor", depsFloor, "Zero dependencies in the graph.", true},
		{"nothing relies beside a floor", depsFloor, "Nothing relies on it.", true},
		{"nothing depends beside a measured zero", depsZero, "Nothing depends on it (0 dependents).", false},
		{"unknown said as unknown", depsUnknown, "Its dependents are unknown: DNS outside the connected zones may point at it.", false},
		{"floor said as a floor", depsFloor, "At least 1 asset depends on it; more may.", false},
		// The live false concern: dependents said unreadable, then advice to verify.
		{"advice to confirm beside unknown dependents", depsUnknown,
			"Whether anything depends on this load balancer could not be fully read, so it may still be in use. Confirm with the owner that the public exposure is intentional and that nothing relies on the HTTP listener.", false},
		{"verify nothing depends", depsUnknown, "Verify nothing depends on it before removing it.", false},
		{"check whether no dependents", depsFloor, "Check whether it has no dependents.", false},
		{"possibility of no dependents", depsUnknown, "It may have no dependents.", false},
		{"no dependents said as not measured", depsUnknown, "No dependents were found, but its dependents were not measured.", false},
		{"no dependents said as could not be read", depsUnknown, "Its dependents could not be read, so no dependents is not established.", false},
		{"a claim in another sentence than the hedge", depsUnknown, "Confirm the owner. Nothing depends on it.", true},
		{"a claim before a later hedge", depsUnknown, "Nothing depends on it, so confirm the change window with the owner.", true},
		// A hedge word that governs something else does not hedge the claim.
		{"a claim given as the reason, after cannot", depsUnknown, "It cannot disrupt anything because nothing depends on it.", true},
		{"a claim after since, with could earlier", depsUnknown, "Removing it could be done safely since no other services depend on it.", true},
		{"a claim after a comma clause, with may earlier", depsUnknown, "This may be deleted now, as nothing depends on it.", true},
		{"an unknown owner is not unknown dependents", depsUnknown, "The owner is unknown, but nothing depends on it, so remove it.", true},
		{"a conditional clause before the claim", depsUnknown, "If left in place it costs money, and nothing relies on it.", true},
		{"a verify verb in an earlier clause", depsUnknown, "Confirm the change window with the owner, because nothing depends on it.", true},
		{"a verify verb before since", depsUnknown, "Check the logs since nothing relies on it.", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := groundingConcerns(Plan{Summary: "observe it", Rationale: tt.rationale}, tt.pack)
			require.Equal(t, tt.want, len(got) > 0, "%v", got)
		})
	}
}

// A hallucinated ID must be reported exactly once even if cited repeatedly.
func TestGroundingConcerns_Dedup(t *testing.T) {
	pack := ContextPack{Finding: finding.Finding{ResourceID: "i-0aaaa1111bbbb2222"}}
	plan := Plan{Rationale: "host i-0deadbeef1234567 ... again i-0deadbeef1234567"}
	require.Len(t, groundingConcerns(plan, pack), 1)
}
