package respond

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

// sweepPack assembles the pack one sweep builds for f from what its reads
// returned, in the order they returned it.
func sweepPack(f finding.Finding, br asset.BlastRadius, peers []finding.Finding, supply *SupplyChainPath) ContextPack {
	if supply == nil && f.Source == "supply_chain" {
		supply = unreadSupplyChain(f.ResourceID)
	}
	pack := NewReadService(nil, nil, nil).assemblePack(f, br, true,
		packInputs{peers: peers, peersKnown: true, supply: supply, depsKnown: true}, seedInputs{})
	pack.FactorsKnown = true
	return pack
}

func fingerprintsOf(f finding.Finding, br asset.BlastRadius, pack ContextPack, facts memberFacts) (string, string) {
	in := fingerprintInput(f, br, pack, facts)
	return reasoncache.Fingerprint(in), reasoncache.EvidenceFingerprint(in)
}

// packageFinding is a distro CVE on a package that carries many more CVEs
// than the pack keeps, most of them tied on score.
var packageFinding = finding.Finding{ID: "self", Source: "supply_chain", Type: "package",
	ResourceID: "pkg:deb/ubuntu/libexample@1.0", ResourceType: "package", CheckID: "CVE-2026-0001", ScoreBand: "high", Score: 65}

func samePackagePeers() []finding.Finding {
	var peers []finding.Finding
	for i := range maxPeers + 6 {
		band, score := "high", uint8(62)
		if i%4 == 0 {
			// A score that drifts within its band between sweeps.
			score = 61
		}
		peers = append(peers, finding.Finding{ID: fmt.Sprintf("p%02d", i), Type: "package",
			CheckID: fmt.Sprintf("CVE-2026-1%03d", i), ResourceID: packageFinding.ResourceID, ScoreBand: band, Score: score})
	}
	return peers
}

// Two sweeps over the same material state give the same fingerprints though
// the store returned the peers in another order and their scores drifted
// within their band: the peers the pack keeps were chosen by raw score, so
// peers tied on it were kept in read order and the fingerprint cycled through
// a few values, a new decision on nearly every sweep.
func TestFingerprint_StableAcrossPeerReadOrderAndScoreDrift(t *testing.T) {
	first := samePackagePeers()
	second := slices.Clone(first)
	slices.Reverse(second)
	for i := range second {
		if second[i].Score == 61 {
			second[i].Score = 63
		}
	}
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: packageFinding.ResourceID, Type: "package"}}}
	facts := memberFacts{exposureKnown: true, exposureFresh: true, workloadsKnown: true}

	fp1, ev1 := fingerprintsOf(packageFinding, br, sweepPack(packageFinding, br, first, nil), facts)
	fp2, ev2 := fingerprintsOf(packageFinding, br, sweepPack(packageFinding, br, second, nil), facts)
	require.Equal(t, fp1, fp2)
	require.Equal(t, ev1, ev2)

	// A peer moving into a higher band is still new context.
	third := slices.Clone(first)
	third[len(third)-1].ScoreBand, third[len(third)-1].Score = "page", 90
	fp3, _ := fingerprintsOf(packageFinding, br, sweepPack(packageFinding, br, third, nil), facts)
	require.NotEqual(t, fp1, fp3)
}

// The members and workloads a sweep reads come back in any order, and the
// exposure sweep behind them is fresh or not: two sweeps over the same
// state give the same fingerprints either way, including when the exposure
// sweep is stale and the exposure-evaluated workloads count by id.
func TestFingerprint_StableAcrossMemberOrderAndExposureFreshness(t *testing.T) {
	vms := []WorkloadSummary{{ID: "i-0aaaaaaaaaaaaaaa1", Type: "ec2_instance"}, {ID: "i-0aaaaaaaaaaaaaaa2", Type: "ec2_instance"},
		{ID: "i-0aaaaaaaaaaaaaaa3", Type: "ec2_instance"}}
	rows := map[string]asset.Asset{}
	for _, w := range vms {
		rows[w.ID] = asset.Asset{ID: w.ID, Type: w.Type, PublicIP: "203.0.113.7"}
	}
	supply := func(order []WorkloadSummary) *SupplyChainPath {
		return &SupplyChainPath{Workloads: order, Running: len(order), RepoRead: LineageComplete, WorkloadRead: LineageComplete,
			DeployState: asset.DeployDeployed, ExposureKnown: true, ExposureTier: asset.PublicAccessConfirmed}
	}
	reversed := slices.Clone(vms)
	slices.Reverse(reversed)
	members := []asset.Asset{{ID: packageFinding.ResourceID, Type: "package"}, {ID: "sg-0aaaaaaaa", Type: "security_group"}, {ID: "vpc-0aaaaaaaa", Type: "vpc"}}
	brA := asset.BlastRadius{Assets: members}
	brB := asset.BlastRadius{Assets: []asset.Asset{members[0], members[2], members[1]}}

	for _, fresh := range []bool{true, false} {
		t.Run(fmt.Sprintf("exposure fresh=%t", fresh), func(t *testing.T) {
			facts := memberFacts{exposureKnown: true, exposureFresh: fresh, workloads: rows, workloadsKnown: true}
			fp1, ev1 := fingerprintsOf(packageFinding, brA, sweepPack(packageFinding, brA, samePackagePeers(), supply(vms)), facts)
			fp2, ev2 := fingerprintsOf(packageFinding, brB, sweepPack(packageFinding, brB, samePackagePeers(), supply(reversed)), facts)
			require.Equal(t, fp1, fp2)
			require.Equal(t, ev1, ev2)
		})
	}

	// The freshness turning is a change in what is known about the members.
	stale := memberFacts{exposureKnown: true, exposureFresh: false, workloads: rows, workloadsKnown: true}
	fresh := stale
	fresh.exposureFresh = true
	pack := sweepPack(packageFinding, brA, samePackagePeers(), supply(vms))
	_, evStale := fingerprintsOf(packageFinding, brA, pack, stale)
	_, evFresh := fingerprintsOf(packageFinding, brA, pack, fresh)
	require.NotEqual(t, evStale, evFresh)
}

// flipReasoner answers observe and remediate in turn, as a model sampled
// twice on the same evidence can.
type flipReasoner struct{ n int }

func (r *flipReasoner) Reason(context.Context, ContextPack) (Plan, error) {
	r.n++
	class := ClassObserve
	if r.n%2 == 0 {
		class = ClassRemediate
	}
	return Plan{ActionClass: class, Summary: "plan " + string(class), Rationale: testRationale}, nil
}

// A finding decided again on unchanged evidence (only its members' ids moved)
// keeps its plan: the model is not asked again, so its class cannot flip
// between observe and escalate on the same evidence and no new decision is
// recorded.
func TestDecide_UnchangedEvidenceIsNotDecidedAgain(t *testing.T) {
	cache, audit := newFakeCache(), &fakeAudit{}
	rsn := &flipReasoner{}
	var classes []ActionClass
	for _, blast := range []namedBlast{pods("pod-a"), pods("pod-b"), pods("pod-c")} {
		d, err := escalatingSvc(rsn, cache, blast, audit, nil).Decide(context.Background(), aFinding)
		require.NoError(t, err)
		classes = append(classes, d.Plan.ActionClass)
	}
	require.Equal(t, 1, rsn.n, "reasoned once")
	require.Equal(t, []ActionClass{ClassObserve, ClassObserve, ClassObserve}, classes)
	require.Len(t, audit.events, 1)

	// New evidence is reasoned and recorded.
	_, err := escalatingSvc(rsn, cache, pods("pod-d", "pod-e"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Equal(t, 2, rsn.n)
	require.Len(t, audit.events, 2)
}

// A leaked secret's validity and a threat detection's own evidence are part
// of the fingerprints, absent validity reading as unknown; no other
// finding's fingerprint carries them.
func TestFindingEvidenceParts(t *testing.T) {
	secret := func(v string) finding.Finding {
		f := finding.Finding{ID: "s1", Source: "ghas_secrets", Type: "secret", ResourceID: "org/repo"}
		if v != "" {
			f.Metadata = map[string]string{finding.SecretValidityKey: v}
		}
		return f
	}
	require.Equal(t, []string{"secret:validity=unknown"}, findingEvidenceParts(secret("")))
	require.Equal(t, findingEvidenceParts(secret("")), findingEvidenceParts(secret(finding.SecretValidityUnknown)))
	require.Equal(t, []string{"secret:validity=inactive"}, findingEvidenceParts(secret(finding.SecretValidityInactive)))

	evidenceOf := func(f finding.Finding) string {
		br := asset.BlastRadius{Assets: []asset.Asset{{ID: f.ResourceID}}}
		_, ev := fingerprintsOf(f, br, sweepPack(f, br, nil, nil), memberFacts{exposureKnown: true, exposureFresh: true, workloadsKnown: true})
		return ev
	}
	require.NotEqual(t, evidenceOf(secret(finding.SecretValidityActive)), evidenceOf(secret(finding.SecretValidityInactive)),
		"GitHub finding the key revoked is new evidence")

	threat := func(desc, updated string) finding.Finding {
		return finding.Finding{ID: "t1", Source: "aws_guardduty", Type: "threat", ResourceID: "arn:aws:iam::111122223333:role/r",
			CheckID: "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS", ScoreBand: "page",
			Description: desc, Metadata: map[string]string{finding.GuardDutyUpdatedAtKey: updated}}
	}
	before := evidenceOf(threat("Credentials used from external IP address 198.51.100.10.", "2026-12-26T10:00:00Z"))
	require.NotEqual(t, before, evidenceOf(threat("Credentials used from external IP address 198.51.100.20.", "2026-12-26T10:00:00Z")),
		"a new source IP is new evidence")
	require.NotEqual(t, before, evidenceOf(threat("Credentials used from external IP address 198.51.100.10.", "2026-12-27T15:11:35Z")),
		"a GuardDuty update is new evidence")
	require.Equal(t, before, evidenceOf(threat("Credentials used from external IP address 198.51.100.10.", "2026-12-26T10:00:00Z")))

	require.Empty(t, findingEvidenceParts(aFinding), "no other finding's fingerprint moves")
	require.Empty(t, findingEvidenceParts(packageFinding))
}
