package assetctx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
)

// fakeBlast answers the blast walk for one asset, or fails it.
type fakeBlast struct {
	a   asset.Asset
	err error
}

func (f fakeBlast) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	if f.err != nil {
		return asset.BlastRadius{}, f.err
	}
	return asset.BlastRadius{SeedID: f.a.ID, Assets: []asset.Asset{f.a, {ID: "reach-1"}}, Truncated: true}, nil
}

// fakeFindings answers List by exact ResourceID + Source, the way the CH repo
// does, so a test can tell an ID-keyed query from a name-keyed one.
type fakeFindings struct {
	byKey   map[string][]finding.Finding // keyed "<resource_id>|<source>"
	errFor  string                       // a Source whose read fails
	called  []finding.Filter
	counted int
}

func (f *fakeFindings) List(_ context.Context, flt finding.Filter) ([]finding.Finding, error) {
	f.called = append(f.called, flt)
	if f.errFor != "" && flt.Source == f.errFor {
		return nil, errors.New("clickhouse down")
	}
	rows := f.byKey[flt.ResourceID+"|"+flt.Source]
	if flt.Cursor != "" {
		for i, r := range rows {
			if finding.EncodeCursor(r, flt.SortByScore) == flt.Cursor {
				rows = rows[i+1:]
				break
			}
		}
	}
	if flt.Limit > 0 && len(rows) > flt.Limit {
		rows = rows[:flt.Limit]
	}
	return rows, nil
}

// OpenCountsByResource counts the ID-keyed rows as the one-read count does:
// alert-only findings apart.
func (f *fakeFindings) OpenCountsByResource(_ context.Context, resourceID string) (finding.ResourceCounts, error) {
	f.counted++
	c := finding.ResourceCounts{BySeverity: map[finding.Severity]int{}}
	for _, r := range f.byKey[resourceID+"|"] {
		if r.AlertOnly() {
			c.Alerts++
			continue
		}
		c.Total++
		c.BySeverity[r.Severity]++
		if r.Severity == finding.SeverityCritical {
			c.Critical++
		}
		if r.KnownExploited {
			c.KEV++
		}
	}
	return c, nil
}

// fakeSuppressions serves fixed rows; a row is expired once its expiry passed.
type fakeSuppressions struct {
	rows  []suppress.Suppression
	err   error
	calls *[]int // len of each requested id set
}

func (f fakeSuppressions) ByFindingIDs(_ context.Context, ids []string) ([]suppress.Suppression, error) {
	if f.calls != nil {
		*f.calls = append(*f.calls, len(ids))
	}
	return f.rows, f.err
}
func (fakeSuppressions) ExpiredNow(s suppress.Suppression) bool { return s.Expired(time.Now()) }

var (
	testAsset = asset.Asset{ID: "i-abc123", Name: "web", Type: "ec2_instance"}
	match     = alertctx.Match{AssetID: "i-abc123", MatchType: alertctx.MatchID, Confidence: alertctx.ConfExact}
)

func assetFindingsByID(fs ...finding.Finding) *fakeFindings {
	return &fakeFindings{byKey: map[string][]finding.Finding{testAsset.ID + "|": fs}}
}

func TestInvestigate_BlastRadiusAndSummary(t *testing.T) {
	svc := NewService(fakeBlast{a: testAsset}, assetFindingsByID(
		finding.Finding{ID: "f1", Score: 90, Severity: finding.SeverityCritical, KnownExploited: true},
		finding.Finding{ID: "f2", Score: 10},
	))
	out := svc.Investigate(context.Background(), testAsset, match, 20)

	require.Equal(t, true, out["blast_radius_known"])
	require.Equal(t, 1, out["blast_radius_count"], "the seed is not part of its own blast radius")
	require.Equal(t, true, out["blast_radius_truncated"])
	require.Equal(t, true, out["findings_known"])
	require.Equal(t, map[string]any{"match_type": alertctx.MatchID, "confidence": alertctx.ConfExact}, out["resolution"])
	summary := out["investigation_summary"].(string)
	require.Contains(t, summary, "2 findings (1 critical, 1 KEV")
	require.Contains(t, summary, "blast radius reaches at least 1 assets")
}

func TestInvestigate_BlastRadiusIsTrimmedToTheCap(t *testing.T) {
	a := asset.Asset{ID: "a"}
	br := fakeBlastMany{n: 5}
	out := NewService(br, &fakeFindings{}).Investigate(context.Background(), a, match, 2)
	require.Len(t, out["blast_radius_assets"], 2)
	require.Equal(t, 5, out["blast_radius_count"], "the count is the full reach, not the trimmed list")
	require.Len(t, out["blast_radius_edges"], 2, "max_blast_radius bounds the edges served too")
	require.Equal(t, 5, out["blast_radius_edges_total"])
	require.Equal(t, true, out["blast_radius_edges_cut"])
}

type fakeBlastMany struct{ n int }

func (f fakeBlastMany) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "a"}}}
	for i := 0; i < f.n; i++ {
		br.Assets = append(br.Assets, asset.Asset{ID: string(rune('b' + i))})
		br.Edges = append(br.Edges, asset.Edge{SrcID: "a", DstID: string(rune('b' + i))})
	}
	return br, nil
}

// A failed blast walk is NOT MEASURED, never "reaches 0 assets".
func TestInvestigate_FailedBlastWalkIsUnknownNotZero(t *testing.T) {
	out := NewService(fakeBlast{err: errors.New("walk failed")}, assetFindingsByID()).
		Investigate(context.Background(), testAsset, match, 20)
	require.Equal(t, false, out["blast_radius_known"])
	require.NotContains(t, out, "blast_radius_count")
	require.Contains(t, out["investigation_summary"], "blast radius unavailable")
}

// A failed findings read is NOT MEASURED, never "0 findings" — including the
// name-keyed read that carries a threat detection.
func TestInvestigate_FailedFindingsReadIsUnknownNotZero(t *testing.T) {
	role := asset.Asset{ID: "arn:aws:iam::1:role/ops", Name: "ops", Type: "iam_role"}
	svc := NewService(fakeBlast{a: role}, &fakeFindings{errFor: "aws_guardduty"})
	out := svc.Investigate(context.Background(), role, match, 20)
	require.Equal(t, false, out["findings_known"], "a failed name-keyed read makes the list partial")
	require.NotContains(t, out, "findings")
	require.NotContains(t, out, "suppression_known", "no findings, no suppression claim")
	require.Contains(t, out["investigation_summary"], "findings unavailable")
	require.NotContains(t, out["investigation_summary"], "0 findings")
}

func TestInvestigate_SuppressionStanding(t *testing.T) {
	now := time.Now()
	findings := assetFindingsByID(
		finding.Finding{ID: "open", Score: 50},
		finding.Finding{ID: "silenced", Score: 40},
		finding.Finding{ID: "lapsed", Score: 30},
	)
	rows := []suppress.Suppression{
		{FindingID: "silenced", Reason: "accepted risk", SuppressedBy: "ana", ExpiresAt: now.Add(time.Hour)},
		{FindingID: "lapsed", Reason: "old", SuppressedBy: "bo", ExpiresAt: now.Add(-time.Hour)},
		{FindingID: "unrelated", Reason: "x", ExpiresAt: now.Add(time.Hour)},
	}

	tests := []struct {
		name         string
		suppressions Suppressions
		wantKnown    bool
		wantSummary  string
	}{
		{"known", fakeSuppressions{rows: rows}, true, "1 suppressed, 1 expired exceptions"},
		{"read failed", fakeSuppressions{err: errors.New("pg down")}, false, ""},
		{"not wired", nil, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService(fakeBlast{a: testAsset}, findings)
			if tc.suppressions != nil {
				svc = svc.WithSuppressions(tc.suppressions)
			}
			out := svc.Investigate(context.Background(), testAsset, match, 20)
			require.Equal(t, true, out["findings_known"])
			require.Equal(t, tc.wantKnown, out["suppression_known"])

			views := out["findings"].([]FindingView)
			require.Len(t, views, 3)
			byID := map[string]FindingView{}
			for _, v := range views {
				byID[v.ID] = v
			}
			summary := out["investigation_summary"].(string)

			if !tc.wantKnown {
				for _, v := range views {
					require.False(t, v.SuppressionKnown)
					require.Nil(t, v.IsSuppressed, "a failed read must never read as not suppressed")
					require.Nil(t, v.ExceptionExpired)
					require.Nil(t, v.Suppression)
				}
				require.NotContains(t, summary, "suppressed")
				require.Contains(t, out, "suppression_reason")
				return
			}

			require.NotContains(t, out, "suppression_reason")
			require.Contains(t, summary, tc.wantSummary)
			require.True(t, byID["open"].SuppressionKnown)
			require.False(t, *byID["open"].IsSuppressed)
			require.False(t, *byID["open"].ExceptionExpired)
			require.Nil(t, byID["open"].Suppression)

			silenced := byID["silenced"]
			require.True(t, *silenced.IsSuppressed)
			require.False(t, *silenced.ExceptionExpired)
			require.Equal(t, "accepted risk", silenced.Suppression.Reason)
			require.Equal(t, "ana", silenced.Suppression.SuppressedBy)
			require.False(t, silenced.Suppression.ExpiresAt.IsZero())

			lapsed := byID["lapsed"]
			require.False(t, *lapsed.IsSuppressed, "an expired suppression is expired, not suppressed")
			require.True(t, *lapsed.ExceptionExpired)
			require.Equal(t, "old", lapsed.Suppression.Reason)
		})
	}
}

// An aws_guardduty iam_user finding is keyed by the role NAME while the asset
// is keyed by ARN, so an ID-only join reports "0 findings" for a role with an
// active detection. The merge must find it, and sort it to the front.
func TestInvestigate_MergesNameKeyedGuardDutyFinding(t *testing.T) {
	const (
		roleName = "orders-app-Task"
		roleARN  = "arn:aws:iam::111122223333:role/" + roleName
	)
	findings := &fakeFindings{byKey: map[string][]finding.Finding{
		roleARN + "|": {{ID: "low-1", Score: 10, ResourceID: roleARN}},
		roleName + "|aws_guardduty": {
			{ID: "gd-1", Score: 61, Source: "aws_guardduty", ResourceType: "iam_user", ResourceID: roleName},
			{ID: "gd-other", Score: 99, Source: "aws_guardduty", ResourceType: "ec2_instance", ResourceID: roleName},
		},
	}}
	a := asset.Asset{ID: roleARN, Name: roleName, Type: "iam_role"}
	out := NewService(fakeBlast{a: a}, findings).Investigate(context.Background(), a, match, 20)

	views := out["findings"].([]FindingView)
	require.Len(t, views, 2, "only the verified name-keyed resource type joins")
	require.Equal(t, "gd-1", views[0].ID, "the higher-scoring detection sorts ahead of the routine finding")
	require.Equal(t, "low-1", views[1].ID)
	require.Contains(t, out["investigation_summary"], "2 findings")
}

// Merging the name-keyed rows and sorting must not do so in the ID-keyed
// page's backing array, and the count adds the name-keyed rows to the one
// read of the ID-keyed ones, each once.
func TestInvestigate_CountsIDAndNameKeyedFindingsOnce(t *testing.T) {
	const roleName = "app-role"
	roleARN := "arn:aws:iam::111111111111:role/" + roleName
	byID := make([]finding.Finding, 150)
	for i := range byID {
		byID[i] = finding.Finding{ID: fmt.Sprintf("f%03d", i), Score: uint8(150 - i/2), ResourceID: roleARN}
	}
	findings := &fakeFindings{byKey: map[string][]finding.Finding{
		roleARN + "|":               byID,
		roleName + "|aws_guardduty": {{ID: "gd-1", Score: 255, Source: "aws_guardduty", ResourceType: "iam_user", ResourceID: roleName}},
	}}
	a := asset.Asset{ID: roleARN, Name: roleName, Type: "iam_role"}
	out := NewService(fakeBlast{a: a}, findings).WithFindingCounts(findings).Investigate(context.Background(), a, match, 20)
	require.Equal(t, 151, out["findings_count"], "every finding once: 150 by id and one by name")
	require.Equal(t, "gd-1", out["findings"].([]FindingView)[0].ID)
}

// Asset names are not unique — every VPC has a security group called
// "default". Only the verified name-keyed types may take the name path.
func TestInvestigate_DoesNotJoinByNameForNonIAMAssets(t *testing.T) {
	findings := &fakeFindings{byKey: map[string][]finding.Finding{
		"sg-123|": {{ID: "own-1", Score: 5, ResourceID: "sg-123"}},
	}}
	a := asset.Asset{ID: "sg-123", Name: "default", Type: "security_group"}
	NewService(fakeBlast{a: a}, findings).Investigate(context.Background(), a, match, 20)
	for _, flt := range findings.called {
		require.NotEqual(t, "default", flt.ResourceID, "must never query findings by a non-unique asset name")
	}
}

func TestAnnotate(t *testing.T) {
	fs := []finding.Finding{{ID: "a"}, {ID: "b"}}
	rows := []suppress.Suppression{{FindingID: "b", ExpiresAt: time.Now().Add(time.Hour)}}

	known := NewService(nil, nil).WithSuppressions(fakeSuppressions{rows: rows}).Annotate(context.Background(), fs)
	require.True(t, known[0].SuppressionKnown)
	require.False(t, *known[0].IsSuppressed)
	require.True(t, *known[1].IsSuppressed)

	failed := NewService(nil, nil).WithSuppressions(fakeSuppressions{err: errors.New("down")}).Annotate(context.Background(), fs)
	require.Len(t, failed, 2, "a failed suppression read does not drop findings")
	require.False(t, failed[1].SuppressionKnown)
	require.Nil(t, failed[1].IsSuppressed)

	require.NotNil(t, NewService(nil, nil).Annotate(context.Background(), nil), "an empty list encodes as [], not null")
}

func TestReachableFrom(t *testing.T) {
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "seed"}, {ID: "x"}, {ID: "y"}}}
	got := ReachableFrom(br, "seed")
	require.Len(t, got, 2)
	require.False(t, strings.Contains(got[0].ID+got[1].ID, "seed"))
}

func TestAnnotate_NoFindingsSkipsSuppressionRead(t *testing.T) {
	var calls []int
	sp := fakeSuppressions{err: errors.New("must not be read"), calls: &calls}
	views := NewService(nil, nil).WithSuppressions(sp).Annotate(context.Background(), nil)
	require.Empty(t, views)
	require.Empty(t, calls)

	_ = NewService(nil, nil).WithSuppressions(sp).Annotate(context.Background(), []finding.Finding{{ID: "f1"}, {ID: "f2"}})
	require.Equal(t, []int{2}, calls)
}

func TestInvestigate_FindingsCountIsALowerBoundWhenTheReadHitsItsLimit(t *testing.T) {
	rows := func(n int) []finding.Finding {
		fs := make([]finding.Finding, n)
		for i := range fs {
			fs[i] = finding.Finding{ID: fmt.Sprintf("f%d", i)}
		}
		return fs
	}
	t.Run("a full first page is counted to the exact total in one read", func(t *testing.T) {
		fs := rows(112)
		for i := range fs {
			if i >= 105 {
				fs[i].Severity = finding.SeverityCritical
			}
		}
		findings := assetFindingsByID(fs...)
		out := NewService(fakeBlast{a: testAsset}, findings).WithFindingCounts(findings).
			Investigate(context.Background(), testAsset, match, 20)
		require.NotContains(t, out, "findings_count_at_least")
		require.Equal(t, 112, out["findings_count"])
		require.Len(t, findings.called, 1, "one page read, no paging on")
		require.Equal(t, 1, findings.counted, "one count read")
		require.Len(t, out["findings"], findingsReadLimit, "the list stays one page")
		require.Contains(t, out["investigation_summary"], "112 findings (7 critical, 0 KEV",
			"the counts cover every finding, not the listed ones")
		// The fake blast walk is truncated, so only its clause is a floor.
		require.NotRegexp(t, `at least \d+ findings`, out["investigation_summary"])
	})
	t.Run("without a counter a full page is a lower bound", func(t *testing.T) {
		out := NewService(fakeBlast{a: testAsset}, assetFindingsByID(rows(findingsReadLimit+5)...)).
			Investigate(context.Background(), testAsset, match, 20)
		require.Equal(t, true, out["findings_count_at_least"])
		require.Equal(t, countUnreadPastList, out["findings_count_at_least_reason"])
		require.Contains(t, out["investigation_summary"], fmt.Sprintf("at least %d findings", findingsReadLimit))
	})
	t.Run("a short read is the whole list", func(t *testing.T) {
		out := NewService(fakeBlast{a: testAsset}, assetFindingsByID(rows(findingsReadLimit-1)...)).
			Investigate(context.Background(), testAsset, match, 20)
		require.NotContains(t, out, "findings_count_at_least")
		require.NotContains(t, out["investigation_summary"], "at least 99")
		require.Contains(t, out["investigation_summary"], "99 findings")
	})
}
