package asset

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNamePattern(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"vol-0c3065185c657c754", "vol-*"},
		{"snap-086beaf8aa3100feb", "snap-*"},
		{"i-0dc491297a474f7f4", "i-*"},
		{"ip-10-0-12-60.us-east-2.compute.internal", "ip-*.us-east-*.compute.internal"},
		{"karpenter.k8s.aws/17855850554692688518", "karpenter.k8s.aws/*"},
		{"acme-S3-yellowcorp-cm-79-ew1-cf-Role", "acme-S3-yellowcorp-cm-*-ew1-cf-Role"},
		{"acme-S3-stress-ab-07-ue2-29-Role", "acme-S3-stress-ab-*-ue2-*-Role"},
		{"web01", "web*"},
		{"web-1", "web-*"},
		{"payments-api", "payments-api"},
		{"k8s-node", "k8s-node"},
		{"deadbeef", "deadbeef"},
		{"cafe1234beef", "*"},
		{"2026-12-27", "*"},
		{"", ""},
		{"arn:aws:iam::111111111111:role/acme-admin", "arn:aws:iam::*:role/acme-admin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, NamePattern(tc.name))
			require.True(t, PatternMatches(NamePattern(tc.name), tc.name), "a name matches its own pattern")
		})
	}
}

func TestPatternMatches(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		{"vol-*", "vol-0abc", true},
		{"vol-*", "vol-", true},
		{"vol-*", "snap-0abc", false},
		{"*corp-cm-*-Role", "yellowcorp-cm-79-Role", true},
		{"*corp-cm-*-Role", "yellowcorp-cm-79-Roles", false},
		{"ip-*.compute.internal", "ip-10-0-0-1.us-east-2.compute.internal", true},
		{"web", "web", true},
		{"web", "web2", false},
		{"*", "", true},
		{"", "", true},
		{"", "x", false},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "aXbY", false},
	} {
		require.Equal(t, tc.want, PatternMatches(tc.pattern, tc.name), "%q ~ %q", tc.pattern, tc.name)
	}
}

// Per-tenant roles differ in a word no digit marks (the tenant's colour):
// once three or more of them share every other word they are one pattern,
// keeping the colours' common suffix.
func TestGeneralisePatterns_MergesAVaryingWord(t *testing.T) {
	var ps []string
	for _, c := range []string{"yellow", "cream", "silver", "fuchsia"} {
		ps = append(ps, NamePattern("acme-S3-"+c+"corp-cm-1"+fmt.Sprint(len(c))+"-ew1-cf-Role"))
	}
	ps = append(ps, "acme-admin")
	merged := generalisePatterns(ps)
	for _, p := range ps[:4] {
		require.Equal(t, "acme-S3-*corp-cm-*-ew1-cf-Role", merged[p], p)
		require.True(t, PatternMatches(merged[p], "acme-S3-greencorp-cm-42-ew1-cf-Role"))
	}
	require.Equal(t, "acme-admin", merged["acme-admin"], "a lone name keeps its pattern")
}

func TestGeneralisePatterns_KeepsMeaningfulNamesApart(t *testing.T) {
	for name, ps := range map[string][]string{
		// Merged, these would be acme-*-Role: two literal words left.
		"too few literal words": {"acme-admin-Role", "acme-reader-Role", "acme-writer-Role"},
		// Two values in a position is a choice, not a counter.
		"two variants": {"acme-a-cm-x-Role", "acme-b-cm-x-Role"},
		// Different last words are different shapes.
		"other shape": {"acme-S3-red-cm-Role", "acme-S3-blue-cm-Policy", "acme-S3-green-cm-User"},
	} {
		merged := generalisePatterns(ps)
		for _, p := range ps {
			require.Equal(t, p, merged[p], "%s: %s", name, p)
		}
	}
}

func TestAffixWild(t *testing.T) {
	require.Equal(t, "*corp", affixWild(map[string]bool{"yellowcorp": true, "creamcorp": true, "silvercorp": true}))
	require.Equal(t, "web-*", affixWild(map[string]bool{"web-a": true, "web-b": true, "web-c": true}))
	require.Equal(t, "*", affixWild(map[string]bool{"red": true, "blue": true, "green": true}))
	// A shared prefix and suffix never overlap past the shortest value.
	require.Equal(t, "aa*", affixWild(map[string]bool{"aa": true, "aaa": true, "aaaa": true}))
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

	groups := groupDrift(events, nil)
	require.Len(t, groups, 3)

	require.Equal(t, DriftKindNewExposure, groups[0].Kind, "an exposure change sorts first")
	require.Equal(t, "bastion", groups[0].Pattern)
	require.Equal(t, 1, groups[0].Count)

	vols := groups[1]
	require.Equal(t, "us-east-2", vols.Region)
	require.Equal(t, "vol-*", vols.Pattern)
	require.Equal(t, "vol-*", vols.MutePattern)
	require.Equal(t, 47, vols.Count)
	require.Equal(t, 2, vols.FindingsCount)
	require.Equal(t, 24, vols.MaxScore)
	require.Equal(t, 1, vols.FindingsUnknown, "an unread member makes the findings a lower bound")
	require.Equal(t, 1, vols.ScoreUnknown)
	require.Equal(t, t0, vols.LastDetected)
	require.Equal(t, t0.Add(-46*time.Minute), vols.FirstDetected)
	require.Equal(t, events[0].AssetID, vols.Sample.AssetID, "the sample is the newest member")

	// A group of one names its member, and a mute of it would match its pattern.
	single := groups[2]
	require.Equal(t, "eu-west-1", single.Region)
	require.Equal(t, other.AssetName, single.Pattern)
	require.Equal(t, "vol-*", single.MutePattern)

	for _, g := range groups {
		b, pattern, ok := parseDriftGroupKey(g.Key)
		require.True(t, ok)
		require.Equal(t, g.Pattern, pattern)
		n := 0
		for _, e := range events {
			if inDriftGroup(e, b, pattern) {
				n++
			}
		}
		require.Equal(t, g.Count, n, "a group's key lists exactly its members")
	}
}

func TestParseDriftGroupKey_RejectsForeignKeys(t *testing.T) {
	for _, k := range []string{"", "!!!", "YQ", EncodeDriftGroupKey(driftBucket{kind: "bogus"}, "x")} {
		_, _, ok := parseDriftGroupKey(k)
		require.False(t, ok, k)
	}
}
