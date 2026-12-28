package respond

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func evidenceAndFull(f finding.Finding) (full, evidence string) {
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: f.ResourceID}}}
	return fingerprintsOf(f, br, sweepPack(f, br, nil, nil), memberFacts{exposureKnown: true, exposureFresh: true, workloadsKnown: true})
}

func guardDutyThreat(description, updated string) finding.Finding {
	return finding.Finding{ID: "t1", Source: "aws_guardduty", Type: "threat", ResourceID: "i-0aaaaaaaaaaaaaaa1",
		ResourceType: "ec2_instance", CheckID: "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
		ScoreBand: "page", Description: description, Metadata: map[string]string{finding.GuardDutyUpdatedAtKey: updated}}
}

// A fingerprint part is added only where it carries information: a secret's
// validity only once GitHub reported one, and a threat's description only for
// GuardDuty (Defender and SCC descriptions are fixed text). GuardDuty's update
// time is never evidence: a recurrence that changes nothing else is no new
// footing.
func TestFindingEvidenceParts(t *testing.T) {
	secret := func(v string) finding.Finding {
		f := finding.Finding{ID: "s1", Source: "ghas_secrets", Type: "secret", ResourceID: "org/repo"}
		if v != "" {
			f.Metadata = map[string]string{finding.SecretValidityKey: v}
		}
		return f
	}
	require.Empty(t, findingEvidenceParts(secret("")), "no verdict reported: nothing to hash")
	require.Equal(t, []string{"secret:validity=inactive"}, findingEvidenceParts(secret(finding.SecretValidityInactive)))
	_, active := evidenceAndFull(secret(finding.SecretValidityActive))
	_, inactive := evidenceAndFull(secret(finding.SecretValidityInactive))
	require.NotEqual(t, active, inactive, "GitHub finding the key revoked is new evidence")

	const ip1, ip2 = "Credentials used from external IP address 198.51.100.10.", "Credentials used from external IP address 198.51.100.20."
	full, ev := evidenceAndFull(guardDutyThreat(ip1, "2026-12-26T10:00:00Z"))
	fullIP, evIP := evidenceAndFull(guardDutyThreat(ip2, "2026-12-26T10:00:00Z"))
	require.NotEqual(t, ev, evIP, "a new source IP is new evidence")
	require.NotEqual(t, full, fullIP)
	fullRecur, evRecur := evidenceAndFull(guardDutyThreat(ip1, "2026-12-27T15:11:35Z"))
	require.Equal(t, ev, evRecur, "a recurrence that moves only the update time is no new evidence")
	require.Equal(t, full, fullRecur, "nor a reason to reason again")

	for _, source := range []string{"azure_defender", "gcp_scc"} {
		require.Empty(t, findingEvidenceParts(finding.Finding{Source: source, Type: "threat", Description: "fixed text"}), source)
	}
	require.Empty(t, findingEvidenceParts(aFinding))
	require.Empty(t, findingEvidenceParts(packageFinding))
}

// A GuardDuty finding that recurs (GuardDuty moves only its update time) is
// decided again by the enrich gate but is no new decision: it is not
// recorded, no one is notified again, and its binding, which a person's
// verdict and an emailed link hold, does not move.
func TestDecide_GuardDutyRecurrenceIsNoNewDecision(t *testing.T) {
	cache, audit, notifier := newFakeCache(), &fakeAudit{}, &fakeNotifier{}
	rsn := &countingReasoner{}
	var bindings []string
	for _, updated := range []string{"2026-12-26T10:00:00Z", "2026-12-27T15:11:35Z", "2026-12-27T16:40:00Z"} {
		d, err := escalatingSvc(rsn, cache, namedBlast{}, audit, notifier).Decide(context.Background(),
			guardDutyThreat("Credentials used from external IP address 198.51.100.10.", updated))
		require.NoError(t, err)
		bindings = append(bindings, d.Binding)
	}
	require.Len(t, audit.events, 1, "not recorded again")
	require.Equal(t, 1, notifier.calls, "not notified again")
	require.Equal(t, 1, rsn.n, "not reasoned again")
	require.Equal(t, bindings[0], bindings[1])
	require.Equal(t, bindings[0], bindings[2])
}

// The must-fix class is in the reasoning fingerprint: a class change reasons
// the plan again (the prompt states the class). It is not evidence of its own
// (it derives from the evidence the other parts carry), so the same
// conclusion is no new decision.
func TestFingerprint_MustFixClassReasonsAgainNotRecorded(t *testing.T) {
	elevated, contained := aFinding, aFinding
	elevated.MustFixClass, contained.MustFixClass = "elevated", "contained"
	fullE, evE := evidenceAndFull(elevated)
	fullC, evC := evidenceAndFull(contained)
	require.NotEqual(t, fullE, fullC)
	require.Equal(t, evE, evC)

	cache, audit, rsn := newFakeCache(), &fakeAudit{}, &countingReasoner{}
	for _, f := range []finding.Finding{elevated, contained} {
		_, err := escalatingSvc(rsn, cache, pods("pod-a"), audit, nil).Decide(context.Background(), f)
		require.NoError(t, err)
	}
	require.Equal(t, 2, rsn.n, "the class change is reasoned again")
	require.Len(t, audit.events, 1, "the same conclusion is no new decision")
}

// The finding's routed environment reaches the prompt, and the reasoning
// fingerprint, only where it differs from the resource's classified one: a
// finding whose environment the prompt states as before keeps its
// fingerprint (no global re-reason), while a prod finding on a resource the
// classifier calls unknown is reasoned again, once, as no new decision.
func TestFingerprint_RoutedEnvironmentReasonsAgainNotRecorded(t *testing.T) {
	unstamped, unknown, prod := aFinding, aFinding, aFinding
	unknown.Environment, prod.Environment = "unknown", "prod"
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: aFinding.ResourceID}}}
	require.Equal(t, "prod", sweepPack(prod, br, nil, nil).Provenance.RoutedEnvironment)
	require.Empty(t, routedEnvironment("prod", "prod"), "a routed environment the classifier agrees with is stated once")
	require.Equal(t, "prod", routedEnvironment("prod", "unknown"))
	require.Empty(t, sweepPack(unknown, br, nil, nil).Provenance.RoutedEnvironment, "an unknown routed environment adds nothing")

	fullUnstamped, evUnstamped := evidenceAndFull(unstamped)
	fullUnknown, _ := evidenceAndFull(unknown)
	fullProd, evProd := evidenceAndFull(prod)
	require.Equal(t, fullUnstamped, fullUnknown, "a routed environment that matches the classified one moves nothing")
	require.NotEqual(t, fullUnstamped, fullProd)
	require.Equal(t, evUnstamped, evProd, "routing derives from evidence the other parts carry")

	cache, audit, rsn := newFakeCache(), &fakeAudit{}, &countingReasoner{}
	for _, f := range []finding.Finding{unknown, prod, prod} {
		_, err := escalatingSvc(rsn, cache, pods("pod-a"), audit, nil).Decide(context.Background(), f)
		require.NoError(t, err)
	}
	require.Equal(t, 2, rsn.n, "the routed environment is reasoned once")
	require.Len(t, audit.events, 1, "the same conclusion is no new decision")
}

// A host's high-band GuardDuty detection is kept among the peers however
// many same-band CVEs sit on the host, and whatever order the store returns
// them in.
func TestPeers_ThreatSurvivesAmongManyCVEs(t *testing.T) {
	host := finding.Finding{ID: "self", Source: "cspm", Type: "misconfiguration", ResourceID: "i-0aaaaaaaaaaaaaaa1", ScoreBand: "high"}
	var peers []finding.Finding
	for i := range 20 {
		peers = append(peers, finding.Finding{ID: fmt.Sprintf("cve-%02d", i), Source: "vm_vuln", Type: "vulnerable_dependency",
			CheckID: fmt.Sprintf("CVE-2026-%04d", i), ResourceID: host.ResourceID, ScoreBand: "high", Score: 70,
			Severity: finding.SeverityCritical, KnownExploited: i == 19})
	}
	threat := finding.Finding{ID: "gd", Source: "aws_guardduty", Type: "threat", CheckID: "Backdoor:EC2/C&CActivity.B",
		ResourceID: host.ResourceID, ScoreBand: "high", Score: 65, Severity: finding.SeverityMedium}
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: host.ResourceID, Type: "ec2_instance"}}}
	for _, order := range [][]finding.Finding{append(slices.Clone(peers), threat), append([]finding.Finding{threat}, peers...)} {
		pack := sweepPack(host, br, order, nil)
		require.Len(t, pack.Peers, maxPeers)
		var checks []string
		for _, p := range pack.Peers {
			checks = append(checks, p.CheckID)
		}
		require.Contains(t, checks, threat.CheckID)
		require.Contains(t, checks, "CVE-2026-0019", "a known-exploited CVE ranks ahead of its peers: by check id alone it would be cut")
	}
}

// citesAbsentMember holds a plan to the members the pack holds, by whole
// token: a plan naming an ARN, a cloud id, a pod or a readable name the pack
// no longer holds is reasoned again.
func TestCitesAbsentMember(t *testing.T) {
	pack := ContextPack{
		Finding: finding.Finding{ResourceID: "arn:aws:iam::111122223333:role/app", Title: "Role assumable from outside"},
		Blast: BlastSummary{Count: 2, Known: true, TopReachable: []AssetRef{
			{ID: "i-0aaaaaaaaaaaaaaa1", Name: "payments-db-12", Type: "rds_instance"},
			{ID: "payments/web-6b7c8d9f5-q8z2m", Name: "payments/web-6b7c8d9f5-q8z2m", Type: "k8s_pod"},
		}},
	}
	for name, tc := range map[string]struct {
		text   string
		absent bool
	}{
		"held ARN":              {"Tighten arn:aws:iam::111122223333:role/app.", false},
		"ARN gone":              {"Tighten arn:aws:iam::111122223333:role/old-app.", true},
		"held cloud id":         {"It reaches i-0aaaaaaaaaaaaaaa1.", false},
		"cloud id gone":         {"It reaches i-0bbbbbbbbbbbbbbb2.", true},
		"held pod":              {"Restart web-6b7c8d9f5-q8z2m after the fix.", false},
		"pod gone":              {"Restart web-6b7c8d9f5-x2k4q after the fix.", true},
		"held readable name":    {"It reaches payments-db-12, a production database.", false},
		"readable name gone":    {"It reaches orders_db_7, a production database.", true},
		"substring is no match": {"It reaches payments-db-1, a production database.", true},
		"prose":                 {"Restrict the trust policy to known principals; it is internet-facing.", false},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.absent, citesAbsentMember(Plan{Summary: "plan", Rationale: tc.text}, pack))
		})
	}
}

// A plan stating a count the pack no longer has is reasoned again, though
// the evidence's count bucket is unchanged (2 pods to 3).
func TestClaimsOtherCount(t *testing.T) {
	pack := ContextPack{Blast: BlastSummary{Count: 3, Known: true},
		SupplyChain: &SupplyChainPath{Workloads: []WorkloadSummary{{ID: "a"}, {ID: "b"}}, Running: 2}}
	for name, tc := range map[string]struct {
		text  string
		other bool
	}{
		"current blast":     {"The role reaches 3 assets.", false},
		"stale blast":       {"The role reaches 2 assets.", true},
		"stale radius":      {"It has a blast radius of at least 5.", true},
		"current workloads": {"The package runs on 2 workloads.", false},
		"stale workloads":   {"The package runs on 4 hosts.", true},
		"no count":          {"Upgrade the package to the fixed version.", false},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.other, claimsOtherCount(Plan{Summary: "plan", Rationale: tc.text}, pack))
		})
	}
	unmeasured := ContextPack{Blast: BlastSummary{Known: false}}
	require.True(t, claimsOtherCount(Plan{Rationale: "It reaches 0 assets."}, unmeasured), "an unmeasured radius has no count to state")
}
