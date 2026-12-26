package findingctx

import (
	"strings"
	"testing"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

func TestBuildNarrative_PublicAccessAndKEV(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{
			Title: "RCE in exposed API", ResourceName: "prod-web-1", ResourceType: "ec2_instance",
			Score: 94, CheckID: "CVE-2024-9999",
		},
		Exposure: respond.ExposureFlags{InternetFacing: true, PrivescPeer: true},
		Blast:    respond.BlastSummary{Known: true, Count: 18, ByType: map[string]int{"ec2_instance": 12, "rds_instance": 6}},
		CVE:      &respond.CVEContext{CVEID: "CVE-2024-9999", EPSS: 0.92, KEV: true, FixedVersion: "2.1.0"},
	}
	n := buildNarrative(pack)
	// Report the KEV listing and measured reach separately.
	for _, want := range []string{"prod-web-1", "ec2_instance", "CISA KEV", "EPSS 92%", "fixed in 2.1.0",
		"public access and a privilege-escalation path", "18 other assets", "12 ec2_instance", "Prioritize this exposure"} {
		if !strings.Contains(n, want) {
			t.Errorf("narrative missing %q\ngot: %s", want, n)
		}
	}
}

func TestBuildNarrative_SBOMEvidenceAndUnmeasuredRuntime(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{
			Title: "KEV CVE in unused dependency", ResourceID: "pkg:golang/x/[email protected]", ResourceType: "package",
			Score: 22, CheckID: "CVE-2023-1111",
		},
		Exposure:    respond.ExposureFlags{InternetFacing: false, PrivescPeer: false},
		Blast:       respond.BlastSummary{Count: 0},
		CVE:         &respond.CVEContext{CVEID: "CVE-2023-1111", KEV: true},
		SupplyChain: &respond.SupplyChainPath{RepoIDs: []string{"org/app"}, RepoRead: respond.LineageComplete, WorkloadRead: respond.LineageComplete},
	}
	n := buildNarrative(pack)
	for _, want := range []string{"is internet-exposed is unknown", "blast radius is unmeasured", "No workload deployment link was found for the repositories checked", "exploited in the wild"} {
		if !strings.Contains(n, want) {
			t.Errorf("narrative missing %q\ngot: %s", want, n)
		}
	}
}

// TestBuildNarrative_NotInternetFacingButTransitivelyReachable reproduces the
// live bug: a finding whose direct exposure edge is false (not internet-facing)
// but whose must_fix_reason carries positive transitive-reachability evidence
// from the enrich BFS ("reachable from an internet-exposed asset (2 hops)").
// The narrative must never flatly claim "is not internet-facing" in that case —
// that self-refutes the must_fix_reason shipped in the same payload — and it
// must qualify the direct-vs-transitive distinction instead.
func TestBuildNarrative_NotInternetFacingButTransitivelyReachable(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{
			Title: "Privilege escalation path", ResourceName: "role-ci-deploy", ResourceType: "iam_role",
			Score: 78, MustFixClass: "must_fix",
			MustFixReason: "reachable from an internet-exposed asset (2 hops)",
		},
		Exposure: respond.ExposureFlags{InternetFacing: false, PrivescPeer: true},
		Blast:    respond.BlastSummary{Count: 2},
	}
	n := buildNarrative(pack)

	if strings.Contains(n, "is not internet-facing") {
		t.Errorf("narrative flatly claims not-internet-facing while must_fix_reason asserts transitive reachability, unqualified — self-refuting payload\ngot: %s", n)
	}
	for _, want := range []string{"stored reach assessment is modeled", "reachable from an internet-exposed asset (2 hops)"} {
		if !strings.Contains(n, want) {
			t.Errorf("narrative missing %q — must name the transitive reachability explicitly\ngot: %s", want, n)
		}
	}
}

// Preserve legacy stored reach evidence during the scoring-version rollout.
func TestBuildNarrative_ComposesBlastUnmeasuredFragmentIntoTheSentence(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{
			Title: "Privilege escalation path", ResourceName: "role-ci-deploy", ResourceType: "iam_role",
			Score: 78, MustFixClass: "must_fix",
			MustFixReason: "assumable from an internet-exposed asset · blast radius unmeasured",
		},
		Exposure: respond.ExposureFlags{InternetFacing: false, PrivescPeer: false},
		Blast:    respond.BlastSummary{Count: 0, Known: false},
	}
	n := buildNarrative(pack)

	want := "stored reach assessment is modeled: assumable from an internet-exposed asset · blast radius unmeasured."
	if !strings.Contains(n, want) {
		t.Errorf("narrative missing the composed reason fragment %q\ngot: %s", want, n)
	}
}

func TestBuildNarrative_NotInternetFacingAndNotReachable(t *testing.T) {
	pack := respond.ContextPack{
		Finding:  finding.Finding{Title: "Misconfigured bucket policy", ResourceType: "s3_bucket", Score: 30},
		Exposure: respond.ExposureFlags{InternetFacing: false, PrivescPeer: false},
		Blast:    respond.BlastSummary{Count: 0},
	}
	n := buildNarrative(pack)
	if !strings.Contains(n, "evidence for direct public access is incomplete") {
		t.Errorf("expected an incomplete measurement\ngot: %s", n)
	}
}

func TestBuildNarrative_IncludesFixHint(t *testing.T) {
	pack := respond.ContextPack{
		Finding:  finding.Finding{Title: "Public S3 bucket", ResourceID: "assets-bucket", ResourceType: "s3_bucket", Score: 70},
		Exposure: respond.ExposureFlags{InternetFacing: true},
		Blast:    respond.BlastSummary{Count: 0},
		Impact:   respond.ImpactAssessment{FixLocation: respond.FixLocation{Hint: "block public access on assets-bucket"}},
	}
	n := buildNarrative(pack)
	if !strings.Contains(n, "Fix: block public access on assets-bucket") {
		t.Errorf("narrative missing fix hint\ngot: %s", n)
	}
	// The unset known bit leaves blast radius unmeasured.
	if !strings.Contains(n, "blast radius is unmeasured") {
		t.Errorf("expected unmeasured blast radius\ngot: %s", n)
	}
}

func TestNarrativeKeepsModeledArrivalSeparateFromOnwardBlast(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{Score: 90, MustFixClass: "elevated", MustFixReason: "modeled internet path (weighted distance 1)"},
		Blast:   respond.BlastSummary{Known: true},
	}
	n := buildNarrative(pack)
	for _, want := range []string{"Verify the modeled entry point", "no reachable assets", "evidence for direct public access is incomplete"} {
		if !strings.Contains(n, want) {
			t.Errorf("missing %q in %s", want, n)
		}
	}
	for _, unsupported := range []string{"Isolated", "limited real risk", "real attack path"} {
		if strings.Contains(n, unsupported) {
			t.Errorf("unsupported %q in %s", unsupported, n)
		}
	}
}

// A walk that reached nothing but is only a floor is unmeasured, never "no
// reachable assets": a role whose reach the graph does not model does not
// read as touching nothing.
func TestBuildNarrative_ZeroBlastFloorIsUnmeasured(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{Title: "Credentials exfiltrated", ResourceID: "role", Score: 80},
		Blast:   respond.BlastSummary{Known: true, LowerBound: "data-plane access an identity policy grants is not modelled"},
	}
	n := buildNarrative(pack)
	if strings.Contains(n, "no reachable assets") {
		t.Errorf("a floor of 0 reads as clean: %s", n)
	}
	if !strings.Contains(n, "blast radius is unmeasured") || !strings.Contains(n, "a lower bound: data-plane access") {
		t.Errorf("missing the floor and its reason: %s", n)
	}
}

// A title that already ends in a full stop joins the subject as one sentence.
func TestBuildNarrative_SentenceTitleJoinsSubject(t *testing.T) {
	for _, title := range []string{
		"Credentials were used from an external IP address.",
		"Credentials were used from an external IP address",
	} {
		n := buildNarrative(respond.ContextPack{Finding: finding.Finding{
			Title: title, ResourceID: "arn:aws:iam::1:role/r", ResourceType: "iam_role",
		}})
		if !strings.HasPrefix(n, "Credentials were used from an external IP address on arn:aws:iam::1:role/r (iam_role). ") {
			t.Errorf("title %q: got %s", title, n)
		}
	}
}
