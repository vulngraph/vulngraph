package asset

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNameMask(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"vol-0c3065185c657c754", "vol-#"},
		{"snap-086beaf8aa3100feb", "snap-#"},
		{"i-0dc491297a474f7f4", "i-#"},
		{"ip-10-0-12-60.us-east-2.compute.internal", "ip-#.us-east-#.compute.internal"},
		{"karpenter.k8s.aws/17855850554692688518", "karpenter.k8s.aws/#"},
		{"acme-S3-yellowcorp-cm-79-ew1-cf-Role", "acme-S3-yellowcorp-cm-#-ew1-cf-Role"},
		{"acme-S3-stress-ab-07-ue2-29-Role", "acme-S3-stress-ab-#-ue2-#-Role"},
		{"web01", "web#"},
		{"web-1", "web-#"},
		{"payments-api", "payments-api"},
		{"k8s-node", "k8s-node"},
		{"deadbeef", "deadbeef"},
		{"cafe1234beef", "#"},
		{"2026-12-27", "#"},
		{"", ""},
		{"arn:aws:iam::111111111111:role/acme-admin", "arn:aws:iam::#:role/acme-admin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, NameMask(tc.name))
		})
	}
}

// A row's mask covers only names that differ from it in generated
// characters: its # is not a glob.
func TestNameMaskNeverCoversLetters(t *testing.T) {
	for _, tc := range []struct {
		mask, name string
		want       bool
	}{
		{"web#", "web03", true},
		{"web#", "webadmin", false},
		{"prod-db#", "prod-db12", true},
		{"prod-db#", "prod-dbadmin", false},
		{"vol-#", "vol-0abc123def", true},
		{"vol-#", "snap-0abc123def", false},
		{"data-#", "data-01", true},
		{"data-#", "data-01-old", false},
		{"data-#", "data-payments", false},
		{"ip-#.us-east-#.compute.internal", "ip-10-0-0-1.us-east-2.compute.internal", true},
		{"ip-#.us-east-#.compute.internal", "ip-10-0-0-1.eu-west-1.compute.internal", false},
	} {
		m := DriftMute{AssetType: "x", NameMask: tc.mask}
		got := m.Matches(DriftEvent{Kind: DriftKindNewAsset, AssetType: "x", AssetName: tc.name})
		require.Equal(t, tc.want, got, "%q covers %q", tc.mask, tc.name)
	}
}

func TestGlobMatches(t *testing.T) {
	for _, tc := range []struct {
		glob, name string
		want       bool
	}{
		{"vol-*", "vol-0abc", true},
		{"vol-*", "snap-0abc", false},
		{"acme-*-Role", "acme-anything-at-all-Role", true},
		{"web", "web2", false},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "aXbY", false},
	} {
		require.Equal(t, tc.want, GlobMatches(tc.glob, tc.name), "%q ~ %q", tc.glob, tc.name)
	}
}

func roleEvents(names ...string) []DriftEvent {
	at := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	var es []DriftEvent
	for _, n := range names {
		es = append(es, driftEv(DriftKindNewAsset, "iam_role", n, at))
	}
	return es
}

// Names that differ in letters never share a row, however many share a
// shape and whatever else in them is generated.
func TestGroupDrift_LettersNeverMerge(t *testing.T) {
	var lambdas, apis []string
	for i, team := range []string{"admin", "billing", "search", "ingest", "auth", "growth", "infra", "data"} {
		lambdas = append(lambdas, fmt.Sprintf("acme-prod-%s-LambdaRole-%x", team, 0xa1b2c3d4e5+i))
		apis = append(apis, fmt.Sprintf("acme-%s-api-%02d", team, i+10))
	}
	for name, names := range map[string][]string{
		"8 teams with a hex suffix": lambdas,
		"8 teams with a counter":    apis,
		"environments":              {"acme-prod-api-Role", "acme-stress-api-Role", "acme-load-api-Role"},
		"access levels":             {"acme-admin-data-Role", "acme-reader-data-Role", "acme-writer-data-Role"},
		"tenants on a template":     {"acme-S3-yellowcorp-cm-11-ew1-cf-Role", "acme-S3-creamcorp-cm-12-ew1-cf-Role", "acme-S3-pinkcorp-cm-13-ew1-cf-Role"},
	} {
		groups, _ := groupDrift(roleEvents(names...), nil)
		require.Len(t, groups, len(names), name)
	}

	// Only the generated part differs: one row.
	groups, _ := groupDrift(roleEvents("acme-prod-admin-LambdaRole-a1b2c3d4e5", "acme-prod-admin-LambdaRole-0f9e8d7c6b"), nil)
	require.Len(t, groups, 1)
	require.Equal(t, "acme-prod-admin-LambdaRole-#", groups[0].MuteMask)
}

func driftEv(kind DriftKind, typ, name string, at time.Time) DriftEvent {
	return DriftEvent{
		Kind: kind, AssetID: "id-" + name, AssetName: name, AssetType: typ, Provider: "aws",
		AccountID: "111111111111", Region: "us-east-2", DetectedAt: at, FindingsKnown: true, ScoreKnown: true,
	}
}

func TestGroupDrift(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	var events []DriftEvent
	for i := range 47 {
		e := driftEv(DriftKindNewAsset, "ebs_volume", fmt.Sprintf("vol-0%016x", i*7919+1), t0.Add(-time.Duration(i)*time.Minute))
		if i == 3 {
			e.FindingsCount, e.MaxScore = 2, 24
		}
		if i == 5 {
			e.FindingsKnown, e.ScoreKnown = false, false
		}
		events = append(events, e)
	}
	other := driftEv(DriftKindNewAsset, "ebs_volume", "vol-0aaaaaaaaaaaaaaa1", t0)
	other.Region = "eu-west-1"
	exposed := driftEv(DriftKindNewExposure, "ec2_instance", "bastion", t0.Add(-time.Hour))
	events = append(events, other, exposed)

	groups, members := groupDrift(events, nil)
	require.Len(t, groups, 3)

	require.Equal(t, DriftKindNewExposure, groups[0].Kind, "an exposure change sorts first")
	require.Equal(t, "bastion", groups[0].Pattern)
	require.Equal(t, 1, groups[0].Count)

	vols := groups[1]
	require.Equal(t, "us-east-2", vols.Region)
	require.Equal(t, "vol-#", vols.Pattern)
	require.Equal(t, "vol-#", vols.MuteMask)
	require.Empty(t, vols.MuteName)
	require.Equal(t, 47, vols.Count)
	require.Equal(t, 2, vols.FindingsCount)
	require.Equal(t, 24, vols.MaxScore)
	require.Equal(t, 1, vols.FindingsUnknown, "an unread member makes the findings a lower bound")
	require.Equal(t, 1, vols.ScoreUnknown)
	require.Equal(t, t0, vols.LastDetected)
	require.Equal(t, t0.Add(-46*time.Minute), vols.FirstDetected)
	require.Equal(t, events[0].AssetID, vols.Sample.AssetID, "the sample is the newest member")

	// A group of one names its member, and a mute of it hides that name alone.
	single := groups[2]
	require.Equal(t, "eu-west-1", single.Region)
	require.Equal(t, other.AssetName, single.Pattern)
	require.Equal(t, other.AssetName, single.MuteName)
	require.Empty(t, single.MuteMask, "a group of one is hidden by its exact name, never by a mask")

	for _, g := range groups {
		_, mask, ok := parseDriftGroupKey(g.Key)
		require.True(t, ok)
		require.Equal(t, NameMask(driftDisplayName(g.Sample)), mask)
		require.Len(t, members[g.Key], g.Count, "a group's key lists exactly its members")
		m := DriftMute{AssetType: g.AssetType, Kind: g.Kind, AccountID: g.AccountID, Region: g.Region, NameMask: g.MuteMask, Name: g.MuteName}
		hidden := 0
		for _, e := range events {
			if m.Matches(e) {
				hidden++
			}
		}
		require.Equal(t, g.Count, hidden, "the group's mute hides exactly its members")
	}
}

func TestParseDriftGroupKey_RejectsForeignKeys(t *testing.T) {
	for _, k := range []string{"", "!!!", "YQ", EncodeDriftGroupKey(driftBucket{kind: "bogus"}, "x")} {
		_, _, ok := parseDriftGroupKey(k)
		require.False(t, ok, k)
	}
}
