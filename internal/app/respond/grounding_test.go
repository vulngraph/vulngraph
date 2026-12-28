package respond

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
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

// A concern names the dependents as the context read them: measured as some
// (a contradiction, which calling them unmeasured does not excuse), a floor,
// or not measured. It never says "not measured as zero: 8" of a measured 8.
func TestGroundingConcerns_DependentsNamedAsMeasured(t *testing.T) {
	const claim = "Nothing depends on it, so tightening it is low risk."
	pack := func(imp ImpactAssessment) ContextPack {
		return ContextPack{Blast: BlastSummary{Known: true}, Impact: imp}
	}
	tests := []struct {
		name, text string
		imp        ImpactAssessment
		want       string
	}{
		{"measured eight", claim, ImpactAssessment{Dependents: 8, DependentsKnown: true},
			"rationale says nothing depends on the resource, but its dependents were measured: 8"},
		{"measured one", claim, ImpactAssessment{Dependents: 1, DependentsKnown: true},
			"rationale says nothing depends on the resource, but its dependents were measured: 1"},
		{"measured eight, called unmeasured", "Nothing depends on it, as dependents are not measured.", ImpactAssessment{Dependents: 8, DependentsKnown: true},
			"rationale says nothing depends on the resource, but its dependents were measured: 8"},
		{"a floor", claim, ImpactAssessment{Dependents: 4, DependentsKnown: true, DependentsLowerBound: true},
			"rationale says nothing depends on the resource, but its dependents are only a floor: at least 4, and more may depend on it than were read"},
		{"unknown with a reason", claim, ImpactAssessment{DependentsUnknownReason: "DNS outside the connected zones"},
			"rationale says nothing depends on the resource, but its dependents were not measured (DNS outside the connected zones)"},
		{"unknown", claim, ImpactAssessment{}, "rationale says nothing depends on the resource, but its dependents were not measured"},
		{"measured zero", claim, ImpactAssessment{DependentsKnown: true}, ""},
		{"measured eight, a hedged claim", "Verify nothing depends on it before removing it.", ImpactAssessment{Dependents: 8, DependentsKnown: true}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := groundingConcerns(Plan{Summary: "observe it", Rationale: tt.text}, pack(tt.imp))
			if tt.want == "" {
				require.Empty(t, got)
				return
			}
			require.Equal(t, []string{tt.want}, got)
			require.NotContains(t, got[0], "not measured as zero")
		})
	}
}

// Rewording the dependents concern moves no decision's binding: the digest
// keys it by its lead, so a decision recorded under the old wording ("not
// measured as zero: 8") keeps its standing verdict and is not notified again.
func TestConcernDigest_DependentsWordingIsNotTheIdentity(t *testing.T) {
	const old = "rationale says nothing depends on the resource, but its dependents were not measured as zero: 8"
	got := groundingConcerns(Plan{Summary: "observe it", Rationale: "Nothing depends on it."},
		ContextPack{Blast: BlastSummary{Known: true}, Impact: ImpactAssessment{Dependents: 8, DependentsKnown: true}})
	require.Len(t, got, 1)
	require.NotEqual(t, old, got[0])
	other := "action on an internet-facing asset"
	require.Equal(t, concernDigest([]string{other, old}), concernDigest([]string{got[0], other}))
	require.Equal(t, reasoncache.Binding("ev", "escalated", "modify", "low", "safe", []string{old}),
		reasoncache.Binding("ev", "escalated", "modify", "low", "safe", got))
	require.NotEqual(t, concernDigest([]string{old}), concernDigest([]string{"rationale calls the identity unprivileged, but its privilege tier is high"}),
		"another guardrail is still another digest")
}

// The review probe of #420: every sentence that states nothing depends on the
// resource fires, whatever hedge or unmeasured phrase sits elsewhere in it; a
// hedge that governs the claim, or a clause saying the dependents were not
// measured, does not.
func TestAssertsNoDependents(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"There are no dependents.", true},
		{"No workload depends on this bucket.", true},
		{"No workloads depend on this bucket.", true},
		{"It has zero consumers.", true},
		{"nobody uses it", true},
		{"Nothing uses it.", true},
		{"unused, so deleting is safe", true},
		{"It is safe to remove since it is unused.", true},
		{"Nothing depends on it; if you must, verify later.", true},
		{"Nothing depends on it, so verify later if you like.", true},
		{"We could not confirm dependents, but nothing depends on it.", true},
		{"Verify nothing depends on it before deleting.", false},
		{"This may be deleted now, as nothing depends on it.", true},
		{"It cannot disrupt anything because nothing depends on it.", true},
		{"If you delete it nothing breaks because no one relies on it.", true},
		{"Check the logs and then delete it: nothing depends on it.", true},
		{"Ensure backups exist and delete it as nothing depends on it.", true},
		{"Ensure backups exist then delete it since nothing depends on it.", true},
		{"Ensure backups exist and delete it; nothing depends on it.", true},
		{"Ensure backups exist and then delete it because nothing relies on it.", true},
		{"Confirm the change window and delete the bucket, which has no dependents.", true},
		{"Confirm the change window and delete the bucket which has no dependents.", true},
		{"Make sure to tag it; it has no dependents and is safe to remove.", true},
		{"If unused, it has no dependents.", true},
		{"Nothing depends on it and its owner is unknown.", true},
		{"Nothing depends on it, though reliance on it is not fully known.", false},
		{"Nothing depends on it in use or not measured.", false},
		{"It has no dependents; dependents unknown elsewhere.", true},
		{"No other resources rely on it.", true},
		{"Has 0 dependencies.", true},
		{"No services route to it.", true},
		{"The dependency graph is unknown, but nothing depends on it.", true},
		{"Nothing depends on it, as dependents are not measured.", false},
		// The live rationale, and the hedges that do govern a claim.
		{"Confirm with the owner that the public exposure is intentional and that nothing relies on the HTTP listener.", false},
		{"Check whether it has no dependents.", false},
		{"It may have no dependents.", false},
		{"Its dependents could not be read, so no dependents is not established.", false},
		{"Remove the unused s3:GetObject grant.", false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			require.Equal(t, tc.want, assertsNoDependents(tc.text))
		})
	}
}

// A hallucinated ID must be reported exactly once even if cited repeatedly.
func TestGroundingConcerns_Dedup(t *testing.T) {
	pack := ContextPack{Finding: finding.Finding{ResourceID: "i-0aaaa1111bbbb2222"}}
	plan := Plan{Rationale: "host i-0deadbeef1234567 ... again i-0deadbeef1234567"}
	require.Len(t, groundingConcerns(plan, pack), 1)
}
