package costdata

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
)

func TestPriceOne_HygieneShapes(t *testing.T) {
	started := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		in        asset.IdleResource
		priced    bool
		monthly   float64
		evidence  []string
		basis     []string
		notPriced []string
	}{
		{
			name:      "orphaned snapshot is never priced; its size is a ceiling",
			in:        asset.IdleResource{Type: "ebs_snapshot", Reason: asset.IdleOrphanedSnapshot, SizeGB: 100, SizeKnown: true, RefID: "vol-gone", CreatedAt: started},
			evidence:  []string{"2026-03-01", "vol-gone", "100 GB", "over 90 days"},
			notPriced: []string{"not collected", "100 GB x $0.05 per GB-month = $5.00 is a ceiling"},
		},
		{
			name:      "orphaned snapshot with no size or start time",
			in:        asset.IdleResource{Type: "ebs_snapshot", Reason: asset.IdleOrphanedSnapshot, RefID: "vol-ffffffff"},
			evidence:  []string{"vol-ffffffff"},
			notPriced: []string{"changed blocks it stores, which are not collected"},
		},
		{
			name:      "unused AMI is never priced",
			in:        asset.IdleResource{Type: "ami", Reason: asset.IdleUnusedImage},
			evidence:  []string{"no instance in the inventory runs it", "Launch templates"},
			notPriced: []string{"backing snapshots"},
		},
		{
			name:   "ALB with empty target groups: the base charge, a floor",
			in:     asset.IdleResource{Type: "load_balancer", Reason: asset.IdleLoadBalancer, LBType: "application", TargetGroups: 2},
			priced: true, monthly: 0.0225 * 730,
			evidence: []string{"application", "2 target groups", "have no registered target"},
			basis:    []string{"$0.0225 per hour x 730 hours", "floor"},
		},
		{
			name:   "NLB with no listener",
			in:     asset.IdleResource{Type: "load_balancer", Reason: asset.IdleLoadBalancer, LBType: "network"},
			priced: true, monthly: 0.0225 * 730,
			evidence: []string{"network load balancer is active with no listener"},
			basis:    []string{"floor"},
		},
		{
			name:      "balancer of a type with no list price",
			in:        asset.IdleResource{Type: "load_balancer", Reason: asset.IdleLoadBalancer, LBType: "gateway", TargetGroups: 1},
			evidence:  []string{"1 target group", "has no registered target"},
			notPriced: []string{"no list price is known for load balancer type gateway"},
		},
		{
			name: "stopped instance: its root volume, a floor",
			in: asset.IdleResource{Type: "ec2_instance", Reason: asset.IdleStoppedInstance, StoppedAt: started,
				RefID: "vol-root", RefFound: true, SizeGB: 100, SizeKnown: true, VolumeType: "gp2"},
			priced: true, monthly: 10,
			evidence: []string{"stopped since 2026-03-01", "deliberate standby", "vol-root", "100 GB gp2"},
			basis:    []string{"root volume 100 GB", "data volumes attached to the instance are not collected", "floor"},
		},
		{
			name:      "stopped instance with no EBS root",
			in:        asset.IdleResource{Type: "ec2_instance", Reason: asset.IdleStoppedInstance, StoppedAt: started},
			evidence:  []string{"stopped since 2026-03-01", "deliberate standby"},
			notPriced: []string{"not an EBS volume"},
		},
		{
			name:      "stopped instance whose root volume was not seen",
			in:        asset.IdleResource{Type: "ec2_instance", Reason: asset.IdleStoppedInstance, StoppedAt: started, RefID: "vol-root"},
			notPriced: []string{"vol-root was not seen in the inventory in the last 48 hours"},
		},
		{
			name: "stopped instance whose root volume type was not collected",
			in: asset.IdleResource{Type: "ec2_instance", Reason: asset.IdleStoppedInstance, StoppedAt: started,
				RefID: "vol-root", RefFound: true, SizeGB: 8, SizeKnown: true},
			notPriced: []string{"volume type was not collected"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := priceOne(tc.in)
			require.Equal(t, CategoryHygiene, o.Category)
			require.Equal(t, tc.priced, o.Priced)
			require.InDelta(t, tc.monthly, o.MonthlyUSD, 1e-9)
			require.NotEmpty(t, o.Action)
			for _, s := range tc.evidence {
				require.Contains(t, o.Evidence, s)
			}
			if tc.priced {
				require.Empty(t, o.NotPricedReason)
				for _, s := range tc.basis {
					require.Contains(t, o.PriceBasis, s)
				}
				return
			}
			require.Zero(t, o.MonthlyUSD, "an unpriced item carries no dollar figure")
			require.Empty(t, o.PriceBasis)
			for _, s := range tc.notPriced {
				require.Contains(t, o.NotPricedReason, s)
			}
		})
	}
}

func TestPriceOpportunities_UnassessedIsAFloor(t *testing.T) {
	rep := priceOpportunities(asset.IdleReport{Unassessed: 2})
	require.Equal(t, 2, rep.Unassessed)
	require.True(t, rep.MonthlyKnown)
	require.True(t, rep.MonthlyIsFloor, "undecided resources may be idle: the total can only be higher")
	resp := NewOpportunitiesResponse(rep, OpportunityQuery{})
	require.Equal(t, 2, resp.Unassessed)
	require.True(t, SelectOpportunities(rep, OpportunityQuery{Reason: "unused_ami"}).MatchedIsFloor)
}

type fakeFindings struct {
	got []string
	out []finding.Finding
	err error
}

func (f *fakeFindings) ByResourceIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	f.got = ids
	return f.out, f.err
}

const recA = "Z1/A/www.example.com"

func dnsReport() asset.IdleReport {
	return asset.IdleReport{Resources: []asset.IdleResource{
		{ID: "eip-1", Type: "elastic_ip", Reason: asset.IdleUnassociatedIP, DNSKnown: true,
			DNS: []asset.DNSPointer{{RecordID: recA, Name: "www.example.com", RecordType: "A", MatchedValue: "203.0.113.10"}}},
		{ID: "lb-1", Type: "load_balancer", Reason: asset.IdleLoadBalancer, LBType: "application", DNSKnown: true},
		{ID: "lb-2", Type: "load_balancer", Reason: asset.IdleLoadBalancer, LBType: "application", DNSUnknownWhy: asset.DNSUnknownNoSweep},
		{ID: "vol-1", Type: "ebs_volume", Reason: asset.IdleUnattachedVolume, SizeGB: 10, SizeKnown: true, VolumeType: "gp3", DNSKnown: true},
	}}
}

func opportunity(t *testing.T, rep OpportunityReport, id string) Opportunity {
	t.Helper()
	for _, o := range rep.Items {
		if o.AssetID == id {
			return o
		}
	}
	t.Fatalf("no item %s", id)
	return Opportunity{}
}

func TestOpportunities_DNSLink(t *testing.T) {
	takeover := finding.Finding{ID: "f-1", ResourceID: recA, CheckID: "dns-cname-takeover-risk"}
	for name, tc := range map[string]struct {
		findings      *fakeFindings
		findingsKnown bool
		findingID     string
		note          string
	}{
		"open takeover finding": {
			findings: &fakeFindings{out: []finding.Finding{
				takeover,
				{ID: "f-0", ResourceID: recA, CheckID: "dns-cname-takeover-risk", ResolvedAt: now},
				{ID: "f-2", ResourceID: recA, CheckID: "dns-missing-caa"},
			}},
			findingsKnown: true, findingID: "f-1", note: dnsDanglingNote,
		},
		"no takeover finding states the check's gap": {
			findings:      &fakeFindings{},
			findingsKnown: true, note: dnsDanglingNote + dnsNoFindingGap,
		},
		"finding read fails": {
			findings: &fakeFindings{err: errors.New("clickhouse down")},
			note:     dnsDanglingNote + dnsFindingsUnknown,
		},
		"no finding source wired": {note: dnsDanglingNote + dnsFindingsUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			svc := NewService(&fakeRepo{}).WithIdleSource(fakeIdle{report: dnsReport()})
			if tc.findings != nil {
				svc.WithResourceFindings(tc.findings)
			}
			rep, err := svc.Opportunities(context.Background())
			require.NoError(t, err, "a failed finding read never fails the savings read")
			if tc.findings != nil {
				require.Equal(t, []string{recA}, tc.findings.got, "only the records behind idle items are read")
			}

			eip := opportunity(t, rep, "eip-1")
			require.True(t, eip.DNSKnown)
			require.Equal(t, tc.findingsKnown, eip.DNSFindingsKnown)
			require.Equal(t, tc.findingID, eip.DNSRecords[0].FindingID)
			require.Equal(t, tc.note, eip.DNSNote)
			if tc.findingID != "" {
				require.Equal(t, "dns-cname-takeover-risk", eip.DNSRecords[0].CheckID)
			}

			lb := opportunity(t, rep, "lb-1")
			require.True(t, lb.DNSKnown)
			require.Empty(t, lb.DNSRecords)
			require.Empty(t, lb.DNSNote, "no record points at it: nothing to say")

			unknown := opportunity(t, rep, "lb-2")
			require.False(t, unknown.DNSKnown)
			require.Equal(t, dnsUnknownPrefix+asset.DNSUnknownNoSweep+".", unknown.DNSNote)
		})
	}
}

func TestSelectOpportunities_DNSDangling(t *testing.T) {
	rep := priceOpportunities(dnsReport())
	yes, no := true, false
	ids := func(v OpportunityView) []string {
		var out []string
		for _, o := range v.Items {
			out = append(out, o.AssetID)
		}
		return out
	}
	dangling := SelectOpportunities(rep, OpportunityQuery{DNSDangling: &yes})
	require.Equal(t, []string{"eip-1"}, ids(dangling))
	require.True(t, dangling.MatchedIsFloor, "an item whose link is unknown may also be dangling")

	clean := SelectOpportunities(rep, OpportunityQuery{DNSDangling: &no})
	require.ElementsMatch(t, []string{"lb-1", "vol-1"}, ids(clean), "an unknown link matches neither value")
	require.True(t, clean.MatchedIsFloor)

	all := SelectOpportunities(rep, OpportunityQuery{})
	require.Len(t, all.Items, 4)
}

func TestOpportunitiesList_DNSOnTheWire(t *testing.T) {
	svc := NewService(&fakeRepo{}).WithIdleSource(fakeIdle{report: dnsReport()}).
		WithResourceFindings(&fakeFindings{out: []finding.Finding{{ID: "f/1", ResourceID: recA, CheckID: "dns-cname-takeover-risk"}}})
	h := NewHandler(svc)

	rec := httptest.NewRecorder()
	h.OpportunitiesList(rec, httptest.NewRequest(http.MethodGet, "/api/cost/opportunities?dns_dangling=true", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var body OpportunitiesResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body.Items, 1)
	item := body.Items[0]
	require.True(t, item.DNSKnown)
	require.True(t, item.DNSFindingsKnown)
	require.Equal(t, []dnsRecordResponse{{
		RecordID: recA, RecordPath: "/investigate/assets/Z1%2FA%2Fwww.example.com", Name: "www.example.com", RecordType: "A",
		MatchedValue: "203.0.113.10", FindingID: "f/1", FindingPath: "/investigate/findings/f%2F1", CheckID: "dns-cname-takeover-risk",
	}}, item.DNSRecords)

	rec = httptest.NewRecorder()
	h.OpportunitiesList(rec, httptest.NewRequest(http.MethodGet, "/api/cost/opportunities?dns_dangling=false", nil))
	require.Contains(t, rec.Body.String(), `"dns_records":[]`, "no records is an empty list on the wire, not null")

	rec = httptest.NewRecorder()
	h.OpportunitiesList(rec, httptest.NewRequest(http.MethodGet, "/api/cost/opportunities?dns_dangling=maybe", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

// The takeover check ids the DNS link reads must be real checks: a renamed
// check would silently stop linking.
func TestTakeoverCheckIDsAreRegistered(t *testing.T) {
	reg := checks.Default()
	for id := range takeoverCheckIDs {
		_, ok := reg.ByID(id)
		require.True(t, ok, "%s is not a registered check", id)
	}
}
