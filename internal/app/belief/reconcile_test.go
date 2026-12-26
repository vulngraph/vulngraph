package belief

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A blank must-fix class read "CRITICAL, confirmed, high — no must-fix
// signal" while deploy and exposure were unknown. The claim says reach is
// unknown, and without a page floor the belief is proposed at medium.
func TestReconcile_BlankMustFixClassDoesNotConfirmReach(t *testing.T) {
	now := time.Unix(0, 0)
	cases := []struct {
		name           string
		pageFloor      bool
		wantConfidence string
		wantStatus     string
	}{
		{"no floor", false, ConfidenceMedium, StatusProposed},
		{"KEV page floor", true, ConfidenceHigh, StatusConfirmed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := Reconcile(SeverityInputs{FindingID: "f", ResourceID: "pkg", Score: 97, Band: "page", PageFloor: c.pageFloor}, now)
			require.Equal(t, finding.SeverityCritical, b.Severity)
			require.Contains(t, b.Claim, "reach and exposure are unknown")
			require.NotContains(t, b.Claim, "no must-fix signal")
			require.Equal(t, c.wantConfidence, b.Confidence)
			require.Equal(t, c.wantStatus, b.Status)
			require.NoError(t, b.Validate())
		})
	}
	// The blank-class wording must not overwrite a floor's clause: a
	// pipeline-band finding raised to High by a reach-independent signal says
	// why it is High.
	floored := Reconcile(SeverityInputs{FindingID: "f", ResourceID: "r", Score: 55, Band: "pipeline", HighFloor: true}, now)
	require.Equal(t, finding.SeverityHigh, floored.Severity)
	require.Contains(t, floored.Claim, "reach and exposure are unknown")
	require.Contains(t, floored.Claim, "floors it at high")
	routine := Reconcile(SeverityInputs{FindingID: "f", ResourceID: "r", Score: 80, Band: "page", MustFixClass: "routine"}, now)
	require.Equal(t, StatusConfirmed, routine.Status, "a weighed routine verdict is a class, not missing evidence")
}

func TestReconcile(t *testing.T) {
	now := time.Unix(0, 0)

	// The incoherent case: score 92 (page) but must-fix says controlled → true Low.
	controlled := Reconcile(SeverityInputs{
		FindingID: "f1", ResourceID: "role/admin", Score: 92, Band: "page",
		MustFixClass: "controlled", MustFixReason: "assumption gated by IdP federation",
		TrustEntry: "federated",
	}, now)
	require.NoError(t, controlled.Validate())
	require.Equal(t, finding.SeverityLow, controlled.Severity)
	require.Equal(t, StatusConfirmed, controlled.Status)
	require.Equal(t, "deterministic", controlled.Provenance)
	srcs := map[string]bool{}
	for _, e := range controlled.Evidence {
		srcs[e.Source] = true
	}
	require.True(t, srcs["enrich_score"], "cites the raw score")
	require.True(t, srcs["must_fix"], "cites the must-fix control")
	require.True(t, srcs["trust_entry"], "cites the inbound assumability")

	mustFix := Reconcile(SeverityInputs{
		FindingID: "f2", ResourceID: "x", Score: 61, Band: "high",
		MustFixClass: "must_fix", MustFixReason: "internet-exposed · active privilege-escalation path · blast radius 12",
	}, now)
	require.Equal(t, finding.SeverityCritical, mustFix.Severity)
	var mustFixClause string
	for _, e := range mustFix.Evidence {
		if e.Source == "must_fix" {
			mustFixClause = e.Clause
		}
	}
	require.Equal(t, "internet-exposed · active privilege-escalation path · blast radius 12", mustFixClause,
		"must_fix's evidence clause must cite the finding's own must-fix reason verbatim")
	require.NotContains(t, mustFixClause, "reachable=",
		"must never render the old synthesized reachable=%t hops=%d clause — its inputs were never populated")

	// A must_fix classification with no reason string must still produce a
	// clause, not a blank/fabricated one.
	mustFixNoReason := Reconcile(SeverityInputs{
		FindingID: "f2b", ResourceID: "x", Score: 61, Band: "high", MustFixClass: "must_fix",
	}, now)
	for _, e := range mustFixNoReason.Evidence {
		if e.Source == "must_fix" {
			require.Equal(t, "must-fix evidence recorded without a reason string", e.Clause)
		}
	}

	contained := Reconcile(SeverityInputs{
		FindingID: "f3", ResourceID: "y", Score: 80, Band: "page", MustFixClass: "contained",
	}, now)
	require.Equal(t, finding.SeverityLow, contained.Severity)

	// contained has grounds other than the internet path. A revoked secret in
	// a public repository is readable by anyone; its belief cites the reason
	// it is contained and never claims there is no internet path to it.
	const revoked = "credential exposed in example-org/example-repo — GitHub's validity check reports it inactive (revoked or expired), so it no longer works; anyone can read it"
	containedRevoked := Reconcile(SeverityInputs{
		FindingID: "f3b", ResourceID: "example-org/example-repo", Score: 70, Band: "high",
		MustFixClass: "contained", MustFixReason: revoked,
	}, now)
	require.Equal(t, finding.SeverityLow, containedRevoked.Severity)
	require.NotContains(t, containedRevoked.Claim, "internet")
	var containedEv []Evidence
	for _, e := range containedRevoked.Evidence {
		if e.Source == "must_fix" {
			containedEv = append(containedEv, e)
		}
	}
	require.Equal(t, []Evidence{{Clause: revoked, Source: "must_fix", Fact: revoked}}, containedEv)
	for _, e := range contained.Evidence {
		if e.Source == "must_fix" {
			require.Equal(t, "contained verdict recorded without a reason", e.Clause)
		}
	}

	// elevated is the ONLY class that can carry the "blast radius unmeasured"
	// fragment (must_fix itself requires blastKnown — mustfix.go's promotion
	// condition) — its evidence must cite the real reason string, not a
	// static generic clause that would discard that disclosure.
	elevated := Reconcile(SeverityInputs{
		FindingID: "f5", ResourceID: "w", Score: 65, Band: "high",
		MustFixClass: "elevated", MustFixReason: "assumable from an internet-exposed asset · blast radius unmeasured",
	}, now)
	var elevatedClause string
	for _, e := range elevated.Evidence {
		if e.Source == "must_fix" {
			elevatedClause = e.Clause
		}
	}
	require.Equal(t, "assumable from an internet-exposed asset · blast radius unmeasured", elevatedClause,
		"elevated's evidence clause must cite the finding's own must-fix reason, including the blast-unmeasured disclosure")

	// No must-fix signal → band-derived, still grounded on the score.
	plain := Reconcile(SeverityInputs{FindingID: "f4", ResourceID: "z", Score: 55, Band: "pipeline"}, now)
	require.Equal(t, finding.SeverityMedium, plain.Severity)
	require.NoError(t, plain.Validate())
}

// TestReconcile_MustFixFactIsInstanceSpecific is the instance-specific-Fact
// fix: reconcile.go's must_fix/controlled branches used to
// emit the coarse class label ("must_fix"/"controlled") as Evidence.Fact —
// which violates dedupeEvidence's contract that Fact IS the observed value,
// not a category (see its doc comment). Two genuinely different findings'
// must_fix evidence, both citing the coarse "must_fix" Fact, would have
// silently DROPPED one of them if ever combined through dedupeEvidence
// (which drops on a key collision, not merges). Fact must now be the
// instance-specific reason string, so two different findings' evidence
// survives being combined.
// FormBatch is all or nothing, so one belief that fails Validate fails the
// whole enrich batch, and it fails the same way on every retry. Reconcile must
// therefore produce a valid belief for every input, including a must-fix class
// recorded without a reason string.
func TestReconcile_AlwaysValid(t *testing.T) {
	classes := []string{"", "routine", "elevated", "contained", "controlled", "must_fix", "unknown"}
	bands := []string{"", "page", "high", "pipeline", "monitor"}
	for _, class := range classes {
		for _, band := range bands {
			for _, reason := range []string{"", "a reason"} {
				for _, floors := range [][2]bool{{false, false}, {true, false}, {false, true}, {true, true}} {
					in := SeverityInputs{
						FindingID: "f", ResourceID: "r", Band: band,
						MustFixClass: class, MustFixReason: reason,
						PageFloor: floors[0], HighFloor: floors[1],
					}
					require.NoError(t, Reconcile(in, time.Unix(0, 0)).Validate(),
						"class=%q band=%q reason=%q floors=%v", class, band, reason, floors)
				}
			}
		}
	}
}

func TestReconcile_MustFixFactIsInstanceSpecific(t *testing.T) {
	now := time.Unix(0, 0)
	a := Reconcile(SeverityInputs{
		FindingID: "f1", ResourceID: "x", Score: 61, Band: "high",
		MustFixClass: "must_fix", MustFixReason: "internet-exposed · blast radius 12",
	}, now)
	b := Reconcile(SeverityInputs{
		FindingID: "f2", ResourceID: "y", Score: 88, Band: "page",
		MustFixClass: "must_fix", MustFixReason: "assumable from an internet-exposed asset (2 hops) · blast radius 40",
	}, now)

	var factA, factB string
	for _, e := range a.Evidence {
		if e.Source == "must_fix" {
			factA = e.Fact
		}
	}
	for _, e := range b.Evidence {
		if e.Source == "must_fix" {
			factB = e.Fact
		}
	}
	require.NotEqual(t, factA, factB, "two different findings' must_fix reasons must not share a coarse Fact")

	// Simulate what would happen if the two beliefs' evidence were ever
	// combined (e.g. a shared corroboration pass): both must survive.
	combined := dedupeEvidence(append(append([]Evidence{}, a.Evidence...), b.Evidence...))
	require.Len(t, combined, 4, "enrich_score + must_fix from EACH finding — nothing dropped")
}

// TestReconcile_PageFloorNeverGroundsBelowCritical pins the "confirmed Low KEV"
// hole: whatever must-fix demotion arrives, a page-floored finding (KEV, active
// compromise) is never grounded below the page band's severity.
func TestReconcile_PageFloorNeverGroundsBelowCritical(t *testing.T) {
	now := time.Unix(0, 0)
	for _, class := range []string{"contained", "controlled", "routine", "elevated", "must_fix", ""} {
		b := Reconcile(SeverityInputs{
			FindingID: "f-kev", ResourceID: "i-internal", Score: 85, Band: "page",
			MustFixClass: class, MustFixReason: "no internet-reachable attack path", PageFloor: true,
		}, now)
		require.NoError(t, b.Validate())
		require.Equalf(t, finding.SeverityCritical, b.Severity, "class %q", class)
	}

	contained := Reconcile(SeverityInputs{
		FindingID: "f-plain", ResourceID: "i-internal", Score: 85, Band: "page", MustFixClass: "contained",
	}, now)
	require.Equal(t, finding.SeverityLow, contained.Severity, "without a page floor contained still demotes")
}

// TestReconcile_HighFloorNeverGroundsBelowHigh: a GuardDuty Backdoor/C&C
// detection on an internal EC2 (reach-independent floor at the high band) was
// grounded as a confirmed Low because its host was "contained". The floor says
// "urgent regardless of the internet path", so contained/controlled cannot
// ground it below High — and it never lowers anything already higher.
func TestReconcile_HighFloorNeverGroundsBelowHigh(t *testing.T) {
	now := time.Unix(0, 0)
	for _, class := range []string{"contained", "controlled"} {
		b := Reconcile(SeverityInputs{
			FindingID: "f-cc", ResourceID: "i-internal", Score: 70, Band: "high",
			MustFixClass: class, MustFixReason: "no internet-reachable attack path", HighFloor: true,
		}, now)
		require.NoError(t, b.Validate())
		require.Equalf(t, finding.SeverityHigh, b.Severity, "class %q", class)
	}
	mf := Reconcile(SeverityInputs{FindingID: "f", ResourceID: "r", Score: 90, Band: "page", MustFixClass: "must_fix", HighFloor: true}, now)
	require.Equal(t, finding.SeverityCritical, mf.Severity)
}

// A must-fix or elevated verdict whose reason names evidence that was not
// measured is proposed, not confirmed, unless a page floor confirms the
// severity on its own (KEV, active compromise). A sink's blast (a package the
// walk cannot leave) is unmeasured by construction and confirms as before,
// and so does a leaked public credential whose validity is unknown.
func TestReconcile_UnmeasuredEvidenceIsNotConfirmed(t *testing.T) {
	now := time.Unix(0, 0)
	const kevDeployUnknown = "known-exploited (KEV) vulnerable package — where it runs is unknown (no lineage resolved its deployment), so its reach is unmeasured; held at elevated until a deployment is observed"
	cases := []struct {
		name         string
		class        string
		resourceType string
		reason       string
		pageFloor    bool
		wantStatus   string
	}{
		{"walkable blast unmeasured", "elevated", "iam_role", "active privilege-escalation path · blast radius unmeasured", false, StatusProposed},
		{"stale sweep", "elevated", "ec2_instance", "active privilege-escalation path · blast radius unmeasured: no current correlation sweep covers this resource", false, StatusProposed},
		{"KEV deployment unknown", "elevated", "package", kevDeployUnknown, false, StatusProposed},
		{"sink blast is no gap", "elevated", "package", "active privilege-escalation path · blast radius unmeasured", false, StatusConfirmed},
		{"page floor confirms", "elevated", "iam_role", "active privilege-escalation path · blast radius unmeasured", true, StatusConfirmed},
		{"fully measured", "must_fix", "iam_role", "active privilege-escalation path · blast radius 12", false, StatusConfirmed},
		{"leaked secret, validity unknown", "must_fix", "github_repo", "credential exposed in acme/app — not a test-mode key, validity unknown (GitHub has not reported whether it still works), so graded as urgent; readable by anyone", false, StatusConfirmed},
		{"contained is never downgraded", "contained", "iam_role", "blast radius unmeasured", false, StatusConfirmed},
		{"unproven escalation", "unproven", "iam_role", "privilege-escalation path whose target privilege was not read (unproven, below elevated) · blast radius 9", false, StatusProposed},
		{"unproven escalation beside a page floor", "unproven", "iam_role", "privilege-escalation path whose target privilege was not read (unproven, below elevated)", true, StatusProposed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := Reconcile(SeverityInputs{FindingID: "f", ResourceID: "r", ResourceType: c.resourceType, Score: 65, Band: "high",
				MustFixClass: c.class, MustFixReason: c.reason, PageFloor: c.pageFloor}, now)
			require.Equal(t, c.wantStatus, b.Status)
			require.NoError(t, b.Validate())
		})
	}
}

// A page floor is cited whether or not it moved the severity, so a reader
// can see what confirms the verdict.
func TestReconcile_PageFloorIsAlwaysCited(t *testing.T) {
	b := Reconcile(SeverityInputs{FindingID: "f", ResourceID: "r", Score: 95, Band: "page", MustFixClass: "must_fix",
		MustFixReason: "known-exploited (KEV)", PageFloor: true}, time.Unix(0, 0))
	var facts []string
	for _, e := range b.Evidence {
		facts = append(facts, e.Fact)
	}
	require.Contains(t, facts, "page_floor")
	require.NotContains(t, b.Claim, "floors it at", "a floor that changed nothing adds no claim")
}

// Both gaps at once give one "not confirmed" clause, not two.
func TestReconcile_OneNotConfirmedSuffix(t *testing.T) {
	b := Reconcile(SeverityInputs{FindingID: "f", ResourceID: "r", ResourceType: "iam_role", Score: 65, Band: "high", MustFixClass: "elevated",
		MustFixReason: "modeled internet path (weighted distance 1) · active privilege-escalation path · blast radius unmeasured"}, time.Unix(0, 0))
	require.Equal(t, StatusProposed, b.Status)
	require.Equal(t, 1, strings.Count(b.Claim, "not confirmed"), b.Claim)
}

// A capping class mentions the high score only when the band is a high one:
// on a monitor score the claim would contradict the score evidence beside it.
func TestReconcile_CapClaimNamesHighScoreOnlyOnHighBands(t *testing.T) {
	cases := []struct {
		class, band string
		overstates  bool
	}{
		{"contained", "page", true},
		{"contained", "high", true},
		{"contained", "pipeline", false},
		{"contained", "monitor", false},
		{"contained", "", false},
		{"controlled", "page", true},
		{"controlled", "high", true},
		{"controlled", "pipeline", false},
		{"controlled", "monitor", false},
	}
	for _, tc := range cases {
		t.Run(tc.class+"/"+tc.band, func(t *testing.T) {
			b := Reconcile(SeverityInputs{FindingID: "f", ResourceID: "r", Score: 34, Band: tc.band,
				MustFixClass: tc.class, MustFixReason: "detail"}, time.Unix(0, 0))
			require.Equal(t, finding.SeverityLow, b.Severity)
			require.True(t, strings.HasPrefix(b.Claim, tc.class+" — "), b.Claim)
			if tc.overstates {
				require.Contains(t, b.Claim, "the high score overstates true severity")
			} else {
				require.NotContains(t, b.Claim, "high score")
			}
		})
	}
}
