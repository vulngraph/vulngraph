package reasoncache

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// blast is a walk from "seed" to members of the given kinds, each with a
// fresh id, as a rollout leaves it.
func blast(round string, kinds ...string) FingerprintInput {
	in := FingerprintInput{FindingID: "f", SeedID: "seed", BlastAssetIDs: []string{"seed"}, BlastKinds: kinds}
	for i := range kinds {
		in.BlastAssetIDs = append(in.BlastAssetIDs, round+"-"+string(rune('a'+i)))
	}
	return in
}

// The evidence keeps the blast radius as how many members of each kind it
// reaches, to within a doubling: replaced members are the same evidence; a
// new kind of member, or a doubled count of one, is not.
func TestEvidenceFingerprint_BlastKindsToWithinADoubling(t *testing.T) {
	pods := []string{"k8s_pod env=prod", "k8s_pod env=prod"}
	require.NotEqual(t, Fingerprint(blast("r1", pods...)), Fingerprint(blast("r2", pods...)))
	require.Equal(t, EvidenceFingerprint(blast("r1", pods...)), EvidenceFingerprint(blast("r2", pods...)), "replaced pods")
	require.Equal(t, EvidenceFingerprint(blast("r1", pods...)),
		EvidenceFingerprint(blast("r2", append(pods, "k8s_pod env=prod")...)), "a third pod is within a doubling")

	fivePods := []string{"k8s_pod env=prod", "k8s_pod env=prod", "k8s_pod env=prod", "k8s_pod env=prod", "k8s_pod env=prod"}
	fourPodsAndADatabase := append(fivePods[:4:4], "rds_instance env=prod public=possible")
	require.NotEqual(t, EvidenceFingerprint(blast("r1", fivePods...)), EvidenceFingerprint(blast("r2", fourPodsAndADatabase...)),
		"a pod replaced by a production database is new evidence, though the radius did not grow")
	require.NotEqual(t, EvidenceFingerprint(blast("r1", "k8s_pod env=prod")), EvidenceFingerprint(blast("r1", pods...)), "a doubled reach")
	require.NotEqual(t, EvidenceFingerprint(blast("r1")), EvidenceFingerprint(blast("r1", "k8s_pod env=prod")),
		"nothing reached is not one member reached")
}

// Members (the workloads running a package) are kept by kind and count, not
// by id.
func TestEvidenceFingerprint_MembersByKind(t *testing.T) {
	w1 := FingerprintInput{FindingID: "f", Members: []string{"w1"}, MemberKinds: []string{"k8s_pod"}}
	w2 := FingerprintInput{FindingID: "f", Members: []string{"w2"}, MemberKinds: []string{"k8s_pod"}}
	require.NotEqual(t, Fingerprint(w1), Fingerprint(w2))
	require.NotEqual(t, ContextFingerprint(w1), ContextFingerprint(w2))
	require.Equal(t, EvidenceFingerprint(w1), EvidenceFingerprint(w2))

	vm := FingerprintInput{FindingID: "f", Members: []string{"w3"}, MemberKinds: []string{"ec2_instance"}}
	require.NotEqual(t, EvidenceFingerprint(w1), EvidenceFingerprint(vm), "another kind of workload is new evidence")
	require.NotEqual(t, EvidenceFingerprint(FingerprintInput{FindingID: "f"}), EvidenceFingerprint(w1), "running nowhere is not running somewhere")
}

// Every other part is evidence, the sweep parts included.
func TestEvidenceFingerprint_EveryOtherPartIsEvidence(t *testing.T) {
	require.NotEqual(t, EvidenceFingerprint(FingerprintInput{FindingID: "f", Extra: []string{"x"}}),
		EvidenceFingerprint(FingerprintInput{FindingID: "f"}))
	require.NotEqual(t, EvidenceFingerprint(FingerprintInput{FindingID: "f", SweepExtra: []string{"blast:unknown"}}),
		EvidenceFingerprint(FingerprintInput{FindingID: "f"}), "the sweep parts are evidence")
	require.NotEqual(t, EvidenceFingerprint(FingerprintInput{FindingID: "f"}), Fingerprint(FingerprintInput{FindingID: "f"}),
		"the evidence fingerprint is not the reasoning fingerprint")
}

// A reasoning-logic bump moves the full fingerprint, so every plan is
// reasoned again, but not the evidence: the evidence is hashed under its own
// version, never LogicVersion, so a bump that reaches the same conclusion is
// no new footing on the trail.
func TestEvidenceFingerprint_IgnoresTheReasoningVersion(t *testing.T) {
	in := blast("r1", "k8s_pod env=prod")
	require.NotEqual(t, fingerprint("v-old", in), fingerprint("v-new", in), "a bump moves the full fingerprint")
	require.Equal(t, Fingerprint(in), fingerprint(LogicVersion, in))
	ev := in
	ev.Extra = append(kindCounts("blast", in.BlastKinds), kindCounts("member", nil)...)
	ev.BlastAssetIDs, ev.BlastKinds = nil, nil
	require.Equal(t, fingerprint(evidenceVersion, ev), EvidenceFingerprint(in), "the evidence is under evidenceVersion alone")
}

// Bindings tie an approval to the evidence and every conclusion: a changed
// one of them is another binding, the numbers in a guardrail are not.
func TestBinding(t *testing.T) {
	base := Binding("ev", "parked_for_approval", "remediate", "medium", "caution", []string{"blast radius 10.4 above 10"})
	require.Equal(t, base, Binding("ev", "parked_for_approval", "remediate", "medium", "caution", []string{"blast radius 12.9 above 10"}))
	for name, b := range map[string]string{
		"evidence":   Binding("ev2", "parked_for_approval", "remediate", "medium", "caution", []string{"blast radius 10.4 above 10"}),
		"outcome":    Binding("ev", "escalated", "remediate", "medium", "caution", []string{"blast radius 10.4 above 10"}),
		"class":      Binding("ev", "parked_for_approval", "modify", "medium", "caution", []string{"blast radius 10.4 above 10"}),
		"confidence": Binding("ev", "parked_for_approval", "remediate", "high", "caution", []string{"blast radius 10.4 above 10"}),
		"safety":     Binding("ev", "parked_for_approval", "remediate", "medium", "risky", []string{"blast radius 10.4 above 10"}),
		"guardrail":  Binding("ev", "parked_for_approval", "remediate", "medium", "caution", nil),
	} {
		require.NotEqual(t, base, b, name)
	}
	require.Empty(t, Binding("", "parked_for_approval", "remediate", "medium", "caution", nil), "no evidence, no binding")
	require.Equal(t, "fp", Entry{Fingerprint: "fp"}.Binding(), "an entry written before the evidence is bound to its fingerprint")
}

// Moving the workload ids from Extra to Members leaves Fingerprint as it was,
// so no cached plan is reasoned again for it.
func TestFingerprint_MembersHashLikeExtra(t *testing.T) {
	require.Equal(t,
		Fingerprint(FingerprintInput{FindingID: "f", Extra: []string{"a", "w"}}),
		Fingerprint(FingerprintInput{FindingID: "f", Extra: []string{"a"}, Members: []string{"w"}, MemberKinds: []string{"k8s_pod"}}))
}

// The plan digest is what a person read: the summary (case and whitespace
// aside, punctuation not), the blast radius and whether it is a floor, and the
// conclusion (Binding), per finding, in any order.
func TestPlanDigest(t *testing.T) {
	shown := func(summary string, blast int) []PlanShown {
		return []PlanShown{{FindingID: "f1", Summary: summary, BlastRadius: blast, BlastRadiusKnown: true, Binding: "b1"},
			{FindingID: "f2", Summary: "rotate the key", Binding: "b2"}}
	}
	base := PlanDigest(shown("Grant s3:Get* to app-admin", 3))
	require.Equal(t, base, PlanDigest(shown("grant  S3:GET*   to APP-ADMIN", 3)), "case and whitespace are not material")
	require.Equal(t, base, PlanDigest([]PlanShown{shown("Grant s3:Get* to app-admin", 3)[1], shown("Grant s3:Get* to app-admin", 3)[0]}))
	for name, other := range map[string][]PlanShown{
		"underscore for hyphen": shown("Grant s3:Get* to app_admin", 3),
		"a dropped wildcard":    shown("Grant s3:Get to app-admin", 3),
		"another plan":          shown("Delete the bucket policy", 3),
		"another blast radius":  shown("Grant s3:Get* to app-admin", 4),
		"a floor": func() []PlanShown {
			s := shown("Grant s3:Get* to app-admin", 3)
			s[0].BlastRadiusLowerBound = true
			return s
		}(),
		"another conclusion": func() []PlanShown {
			s := shown("Grant s3:Get* to app-admin", 3)
			s[0].Binding = "b1-low-confidence"
			return s
		}(),
	} {
		require.NotEqual(t, base, PlanDigest(other), name)
	}
	require.Empty(t, PlanDigest(nil))
	require.Equal(t, "a < b", MaterialText("  A <  B "))
}
