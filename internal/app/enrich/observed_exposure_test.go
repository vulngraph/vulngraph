package enrich

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// fakeTier is a scripted ExposureTierReader.
type fakeTier struct {
	tier string
	why  asset.ExposureUnknown
	err  error
}

func (f fakeTier) ExposureAssess(context.Context, asset.Asset) (string, asset.ExposureUnknown, error) {
	return f.tier, f.why, f.err
}

// seeded is the context prepare gives a finding's sources: its exposure memo
// over a seed row for its resource.
func seeded(f finding.Finding) context.Context {
	return withExposureMemo(context.Background(), asset.Asset{ID: f.ResourceID, Type: f.ResourceType}, true)
}

// lambdaURLFinding is the audit's row: an exposure check that is not in
// isExposure's list, on a function whose exposure edge is confirmed.
func lambdaURLFinding() finding.Finding {
	return finding.Finding{
		ID: "f-url", Source: "cspm", Type: "exposure", Severity: finding.SeverityHigh,
		CheckID: "aws-lambda-function-url-no-iam-auth", ResourceID: "fn", ResourceType: "lambda_function",
	}
}

// albFinding is an internet-facing load balancer: its own check saw the public
// scheme (isExposure), which the exposure rules may still grade possible.
func albFinding() finding.Finding {
	return finding.Finding{
		ID: "f-alb", Source: "cspm", Type: "exposure", Severity: finding.SeverityMedium,
		CheckID: "aws-alb-internet-facing", ResourceID: "lb", ResourceType: "load_balancer",
	}
}

func TestObservedExposureReason(t *testing.T) {
	confirmed := fakeTier{tier: asset.PublicAccessConfirmed}
	publicBucket := finding.Finding{Source: "cspm", Type: "exposure", Severity: finding.SeverityHigh, CheckID: "aws-s3-public-read", ResourceID: "b"}
	for _, tc := range []struct {
		name   string
		r      ExposureTierReader
		f      finding.Finding
		class  string
		reason string
		want   string
	}{
		{"confirmed edge swaps the routine reason", confirmed, lambdaURLFinding(), MustFixRoutine, NoExploitabilityEvidence, ObservedExposureNoExploitEvidence},
		{"the finding's own exposure check swaps it with no reader", nil, publicBucket, MustFixRoutine, NoExploitabilityEvidence, ObservedExposureNoExploitEvidence},
		{"a possible tier names possible access", fakeTier{tier: asset.PublicAccessPossible}, lambdaURLFinding(), MustFixRoutine, NoExploitabilityEvidence, PossibleExposureNoExploitEvidence},
		{"an own exposure check on a possible tier is possible, not observed", fakeTier{tier: asset.PublicAccessPossible}, albFinding(), MustFixRoutine, NoExploitabilityEvidence, PossibleExposureNoExploitEvidence},
		{"an own exposure check on an unread tier stays observed", fakeTier{err: errors.New("ch down")}, albFinding(), MustFixRoutine, NoExploitabilityEvidence, ObservedExposureNoExploitEvidence},
		{"none is not observed", fakeTier{tier: asset.PublicAccessNone}, lambdaURLFinding(), MustFixRoutine, NoExploitabilityEvidence, NoExploitabilityEvidence},
		{"an unknown tier is not observed", fakeTier{tier: asset.ExposureTierUnknown, why: asset.ExposureUnknownNoSweep}, lambdaURLFinding(), MustFixRoutine, NoExploitabilityEvidence, NoExploitabilityEvidence},
		{"a failed read is not observed", fakeTier{err: errors.New("ch down")}, lambdaURLFinding(), MustFixRoutine, NoExploitabilityEvidence, NoExploitabilityEvidence},
		{"no reader and no own exposure check", nil, lambdaURLFinding(), MustFixRoutine, NoExploitabilityEvidence, NoExploitabilityEvidence},
		{"another routine reason stands", confirmed, lambdaURLFinding(), MustFixRoutine, "privilege escalation path without the reach or blast radius to promote it", "privilege escalation path without the reach or blast radius to promote it"},
		{"another class stands", confirmed, lambdaURLFinding(), MustFixElevated, "x", "x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, observedExposureReason(seeded(tc.f), tc.r, tc.f, tc.class, tc.reason))
		})
	}
}

// The direct-exposure reach factor says "observed" only when public access was
// observed, and keeps the modeled wording otherwise.
func TestInternetReach_DirectExposureWordsTheEvidenceTier(t *testing.T) {
	f := lambdaURLFinding()
	observed, applied, err := InternetReach{Reach: fakeReach{0, true, nil}, Exposure: fakeTier{tier: asset.PublicAccessConfirmed}}.Evaluate(seeded(f), f)
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, observedExposureDetail, observed.Detail)

	modeled, applied, err := InternetReach{Reach: fakeReach{0, true, nil}, Exposure: fakeTier{tier: asset.PublicAccessPossible}}.Evaluate(seeded(f), f)
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, modeledReachDetail(0), modeled.Detail)
	require.Equal(t, observed.Points, modeled.Points, "the wording changes, never the points")
}

// End to end through Enrich: the persisted routine reason names the observed
// public access, so the finding page does not read "no urgency evidence" beside
// "public access observed".
func TestEnrich_RoutineReasonNamesObservedPublicAccess(t *testing.T) {
	seed := asset.Asset{ID: "fn", Type: "lambda_function", LastSeen: time.Now()}
	fw := &fakeFindingWriter{}
	svc := NewService(fw, &fakeSignalRepo{}, nil,
		WithSafetyProvider(fakeSafetyProvider{seed: seed}),
		WithExposureTier(fakeTier{tier: asset.PublicAccessConfirmed}),
	)
	_, err := svc.Enrich(context.Background(), lambdaURLFinding())
	require.NoError(t, err)
	require.Len(t, fw.recorded, 1)
	require.Equal(t, MustFixRoutine, fw.recorded[0].MustFixClass)
	require.Equal(t, ObservedExposureNoExploitEvidence, fw.recorded[0].MustFixReason)
}

// The exposure type factor says observed only when the one rule does: an
// internet-facing load balancer the exposure rules grade possible is worded
// possible, with the same points.
func TestExposureType_WordsTheVerdict(t *testing.T) {
	possible, applied, err := ExposureType{Exposure: fakeTier{tier: asset.PublicAccessPossible}}.Evaluate(seeded(albFinding()), albFinding())
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, exposureTypePossibleDetail, possible.Detail)
	require.NotContains(t, possible.Detail, "observed")

	observed, applied, err := ExposureType{Exposure: fakeTier{tier: asset.PublicAccessConfirmed}}.Evaluate(seeded(albFinding()), albFinding())
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, exposureTypeObservedDetail, observed.Detail)
	require.Equal(t, observed.Points, possible.Points, "the wording changes, never the points")

	unread, _, err := ExposureType{}.Evaluate(seeded(albFinding()), albFinding())
	require.NoError(t, err)
	require.Equal(t, exposureTypeObservedDetail, unread.Detail, "an unread tier leaves the check's observation")
}

// A world-open security group with no members was scored -25 for "no internet
// path" while its finding page said its exposure is unknown: no walk reaches a
// group itself, so that none measures nothing. A role keeps the penalty — the
// walk alone measures its reach.
func TestInternetReach_ExposureInputGetsNoUnreachablePenalty(t *testing.T) {
	notEvaluated := fakeTier{tier: asset.ExposureTierUnknown, why: asset.ExposureUnknownNotEvaluated}
	for _, tc := range []struct {
		name    string
		f       finding.Finding
		applied bool
	}{
		{"security group", finding.Finding{ID: "f-sg", Source: "cspm", Severity: finding.SeverityCritical,
			CheckID: "aws-sg-all-ports-open", ResourceID: "sg-0example", ResourceType: "security_group"}, false},
		{"gcp firewall", finding.Finding{ID: "f-fw", Source: "cspm", Type: "exposure", Severity: finding.SeverityHigh,
			CheckID: "gcp-firewall-open", ResourceID: "fw", ResourceType: "gcp_firewall"}, false},
		{"iam role", reachPrivescFinding(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := InternetReach{Reach: fakeReach{hops: reachNone, ok: true}, Exposure: notEvaluated}
			factor, applied, err := r.Evaluate(seeded(tc.f), tc.f)
			require.NoError(t, err)
			require.Equal(t, tc.applied, applied)
			if tc.applied {
				require.Equal(t, reachUnreachablePenalty, factor.Points)
			}
			hops, known, err := gateReachNone(r.Reach, r.Exposure).InternetHops(seeded(tc.f), tc.f.ResourceID)
			require.NoError(t, err)
			require.Equal(t, tc.applied, known, "the must-fix classifier reads the same gate")
			if known {
				require.Equal(t, reachNone, hops)
			}
		})
	}
}
