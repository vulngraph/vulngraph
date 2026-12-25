package compliance

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
)

type fakeFindingList struct {
	page []finding.Finding
	err  error
	got  finding.Filter
}

func (f *fakeFindingList) List(_ context.Context, flt finding.Filter) ([]finding.Finding, error) {
	f.got = flt
	return f.page, f.err
}

type fakeAssetReader struct{ assets []asset.Asset }

func (f fakeAssetReader) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	var out []asset.Asset
	for _, a := range f.assets {
		for _, id := range ids {
			if a.ID == id {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

const sgCheck = "aws-security-group-world-open-admin-port"

// drillService serves a live list page (what finding.Filter.LiveOnly returns:
// no IaC, no verified-gone resource) with two findings on one resource.
func drillService(t *testing.T, exc []Exception) (*Service, *fakeFindingList) {
	t.Helper()
	open := []finding.Finding{
		{Source: "cspm", CheckID: sgCheck, ResourceID: "sg-open", Severity: finding.SeverityHigh, ScoreBand: "monitor"},
		{Source: "cspm", CheckID: sgCheck, ResourceID: "sg-intended", Severity: finding.SeverityCritical, ScoreBand: "page"},
		{Source: "cspm", CheckID: sgCheck, ResourceID: "sg-third", Severity: finding.SeverityMedium},
	}
	list := &fakeFindingList{page: []finding.Finding{
		{ID: "f-open", Source: "cspm", CheckID: sgCheck, ResourceID: "sg-open", ResourceName: "launch-wizard-6", ResourceType: "security_group",
			Region: "us-east-2", Severity: finding.SeverityHigh, Score: 38, ScoreBand: "monitor", MustFixClass: "routine",
			OwnerTeam: "platform", OwnerSource: "tag", OwnerConfidence: "high", Environment: "prod", FixTarget: "repo:org/infra",
			Remediation: "Restrict the ingress rule.", Metadata: map[string]string{"prov_connector_id": "c1", "note": "seen"}},
		{ID: "f-open-other-source", Source: "nuclei", CheckID: sgCheck, ResourceID: "sg-open", Score: 20},
		{ID: "f-intended", Source: "cspm", CheckID: sgCheck, ResourceID: "sg-intended", ResourceType: "security_group"},
		{ID: "f-unnamed", Source: "cspm", CheckID: sgCheck},
	}}
	assets := fakeAssetReader{assets: []asset.Asset{{ID: "sg-open", AccountID: "123456789012", Name: "launch-wizard-6", PublicIP: "203.0.113.7",
		Metadata: map[string]string{"ingress": `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["10.0.0.0/8"]},{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]`}}}}
	svc := NewService(fakeFindings{findings: open}, &fakeInventory{}, checks.Default(), freshAWS()).
		WithExceptions(&fakeExceptions{rows: exc}, &fakeAudit{}).WithDrilldown(list, assets)
	return svc, list
}

// TestControlResources: a failing check's resources, most urgent first and
// one row per resource, each with its account, the evidence that fails it,
// the fix, the owner and any intended exception; the check counts what the
// control counts: the remaining failing resources, and those set aside.
func TestControlResources(t *testing.T) {
	later := time.Now().Add(24 * time.Hour)
	svc, list := drillService(t, []Exception{intended("CIS-AWS-5.1", sgCheck, "sg-intended", later)})
	page, err := svc.ControlResources(context.Background(), "CIS-AWS-5.1", sgCheck, "", 0)
	require.NoError(t, err)
	require.True(t, list.got.SortByScore, "most urgent first")
	require.True(t, list.got.LiveOnly, "the list holds what the control's state counts, filtered in SQL")
	require.Equal(t, sgCheck, list.got.CheckID)
	require.Equal(t, DefaultResourcesPage, list.got.Limit)

	var ids []string
	for _, it := range page.Items {
		ids = append(ids, it.FindingID)
	}
	require.Equal(t, []string{"f-open", "f-intended", "f-unnamed"}, ids, "a second finding on a listed resource is not a second row")

	open := page.Items[0]
	require.Equal(t, "123456789012", open.AccountID)
	require.True(t, open.AssetKnown)
	require.Equal(t, "platform", open.OwnerTeam)
	require.Equal(t, "high", open.OwnerConfidence)
	require.True(t, open.FixInCode)
	require.Equal(t, "Restrict the ingress rule.", open.Remediation)
	require.Equal(t, []EvidenceItem{
		{Key: "note", Value: "seen", Source: EvidenceFinding},
		{Key: "public_ip", Value: "203.0.113.7", Source: EvidenceInventory},
		{Key: "ingress", Value: "tcp/22 from 0.0.0.0/0; tcp/443 from 10.0.0.0/8", Source: EvidenceInventory},
	}, open.Evidence, "the finding's facts, then the values the check judged, world-open first; provenance keys are not evidence")
	require.Nil(t, open.Intended)

	marked := page.Items[1]
	require.NotNil(t, marked.Intended)
	require.False(t, marked.AssetKnown, "no asset row: account unknown, not empty")
	require.Equal(t, "Security group exposes an admin port to the internet", page.Check.Title)
	require.Equal(t, 2, page.Check.Resources, "the remaining failing resources: sg-open and sg-third")
	require.Equal(t, 1, page.Check.Intended)
	require.True(t, page.Check.ResourcesKnown)
	require.Equal(t, &GradedFindings{Findings: 2, BySeverity: map[string]int{"high": 1, "medium": 1},
		ByScoreBand: map[string]int{"monitor": 1}, Unscored: 1, MaxSeverity: "high"}, page.Check.Graded,
		"the drill-down's grades are the control's: the intended resource's critical finding is set aside")

	// The control's own count agrees with the drill-down's.
	cov, err := svc.Compute(context.Background())
	require.NoError(t, err)
	st := statusOf(t, cov, "CIS-AWS-5.1")
	require.Equal(t, page.Check.Resources, st.FailingChecks[0].Resources)
	require.Equal(t, page.Check.Intended, st.FailingChecks[0].Intended)
}

func TestControlResources_Refusals(t *testing.T) {
	svc, list := drillService(t, nil)
	ctx := context.Background()
	_, err := svc.ControlResources(ctx, "NOPE", sgCheck, "", 0)
	require.ErrorIs(t, err, ErrUnknownControl)
	_, err = svc.ControlResources(ctx, "CIS-AWS-5.1", "aws-ec2-public-ip", "", 0)
	require.ErrorIs(t, err, ErrCheckNotInControl)
	_, err = svc.ControlResources(ctx, "CIS-AWS-5.1", sgCheck, "", MaxResourcesPage+1)
	require.ErrorIs(t, err, ErrInvalidPage)
	list.err = finding.ErrBadCursor
	_, err = svc.ControlResources(ctx, "CIS-AWS-5.1", sgCheck, "garbage", 10)
	require.ErrorIs(t, err, ErrInvalidPage)

	_, err = NewService(fakeFindings{}, &fakeInventory{}, checks.Default(), freshAWS()).ControlResources(ctx, "CIS-AWS-5.1", sgCheck, "", 0)
	require.Error(t, err, "without the drill-down wired nothing is read")
}

func TestEvidenceValue(t *testing.T) {
	tests := []struct{ in, want string }{
		{"203.0.113.7", "203.0.113.7"},
		{`[{"protocol":"-1","cidrs":["::/0"]}]`, "all/all ports from ::/0"},
		{`[{"protocol":"tcp","from_port":0,"to_port":65535,"cidrs":["0.0.0.0/0"]}]`, "tcp/all ports from 0.0.0.0/0"},
		{`[{"protocol":"tcp","from_port":5985,"to_port":5986,"cidrs":["0.0.0.0/0"]}]`, "tcp/5985-5986 from 0.0.0.0/0"},
		{`[{"arn":"x"}]`, `[{"arn":"x"}]`},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, evidenceValue(tt.in), tt.in)
	}
	long := evidenceValue(string(make([]byte, maxEvidenceValue+10)))
	require.Len(t, []rune(long), maxEvidenceValue+1, "a long value is bounded and marked cut")
}
