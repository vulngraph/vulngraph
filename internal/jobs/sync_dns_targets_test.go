package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
)

type fakeDNSTargetStore struct {
	holders []asset.DNSTargetHolder
	err     error
	got     asset.DNSTargetQuery
}

func (f *fakeDNSTargetStore) DNSTargetHolders(_ context.Context, q asset.DNSTargetQuery) ([]asset.DNSTargetHolder, error) {
	f.got = q
	return f.holders, f.err
}

type fakeConnectorList struct {
	conns []connector.Connector
	err   error
}

func (f fakeConnectorList) List(context.Context, bool) ([]connector.Connector, error) {
	return f.conns, f.err
}

// TestStampDNSTakeoverTargets_JudgesHoldersByWhoCanVouch: the verdict a DNS
// record gets depends on whether a current read stands behind its target's
// holder — this sweep, or another connector whose latest sync was complete.
func TestStampDNSTakeoverTargets_JudgesHoldersByWhoCanVouch(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	synced := now.Add(-time.Hour)
	self := connector.Connector{ID: "self", Enabled: true, LastSuccessAt: &synced}
	other := connector.Connector{ID: "other", Enabled: true, LastSuccessAt: &synced}
	partialOther := other
	partialOther.PartialStreak = 1
	excluded := other
	excluded.ExcludedRegions = []string{"eu-west-1"}
	stale := now.Add(-30 * 24 * time.Hour)
	const ip = "203.0.113.10"
	record := asset.Asset{ID: "rec", Type: "dns_record", Name: "app.example.com", Metadata: map[string]string{"type": "A", "values": ip}}
	eip := func(conn string, seen time.Time) asset.DNSTargetHolder {
		return asset.DNSTargetHolder{ID: "eipalloc-1", Type: "elastic_ip", Region: "eu-west-1", ConnectorID: conn, PublicIP: ip, PastPublicIPs: []string{ip}, LastSeen: seen}
	}

	tests := []struct {
		name    string
		sweep   []asset.Asset
		holders []asset.DNSTargetHolder
		conns   []connector.Connector
		partial bool
		want    string
	}{
		{"the sweep's own Elastic IP is live", []asset.Asset{{ID: "eipalloc-1", Type: "elastic_ip", PublicIP: ip}}, nil, nil, false, "live"},
		{"another connector's fresh Elastic IP is live", nil, []asset.DNSTargetHolder{eip("other", synced)}, []connector.Connector{other}, false, "live"},
		{"another connector's complete sync no longer sees it: released", nil, []asset.DNSTargetHolder{eip("other", stale)}, []connector.Connector{other}, false, "missing"},
		{"a partial sync cannot say it is gone", nil, []asset.DNSTargetHolder{eip("other", stale)}, []connector.Connector{partialOther}, false, "unknown"},
		{"a region the connector does not read cannot say it is gone", nil, []asset.DNSTargetHolder{eip("other", stale)}, []connector.Connector{excluded}, false, "unknown"},
		{"a holder no listed connector reads is unknown", nil, []asset.DNSTargetHolder{eip("gone-connector", stale)}, []connector.Connector{other}, false, "unknown"},
		{"this connector's complete sweep did not return it: released", nil, []asset.DNSTargetHolder{eip("self", stale)}, nil, false, "missing"},
		{"this connector's partial sweep did not return it", nil, []asset.DNSTargetHolder{eip("self", stale)}, nil, true, "unknown"},
		{"an instance that let the address go released it", []asset.Asset{{ID: "i-1", Type: "ec2_instance"}},
			[]asset.DNSTargetHolder{{ID: "i-1", Type: "ec2_instance", ConnectorID: "self", PublicIP: ip, PastPublicIPs: []string{ip}, LastSeen: synced}}, nil, false, "missing"},
		{"an IP no account read ever held is unknown", nil, nil, []connector.Connector{other}, false, "unknown"},
		{"a live holder outweighs a released one", nil, []asset.DNSTargetHolder{eip("other", synced), {ID: "i-2", Type: "ec2_instance", ConnectorID: "other", PastPublicIPs: []string{ip}, LastSeen: synced}},
			[]connector.Connector{other}, false, "live"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assets := append([]asset.Asset{record}, tt.sweep...)
			store := &fakeDNSTargetStore{holders: tt.holders}
			stampDNSTakeoverTargets(t.Context(), store, fakeConnectorList{conns: tt.conns}, self, assets, tt.partial, now)
			assert.Equal(t, []string{ip}, store.got.IPs)
			assert.Equal(t, tt.want, assets[0].Metadata["takeover_target"])
			assert.NotContains(t, record.Metadata, "takeover_target", "the stamp clones the metadata it writes")
		})
	}
}

// Load balancers, distributions and buckets are joined by name; one no
// inventory resource holds is missing.
func TestStampDNSTakeoverTargets_NamedTargets(t *testing.T) {
	now := time.Now()
	alb := "app-lb-1234567890.us-east-1.elb.amazonaws.com"
	records := []asset.Asset{
		{ID: "lb", Type: "dns_record", Name: "www.example.com", Metadata: map[string]string{"type": "ALIAS", "values": "dualstack." + alb + "."}},
		{ID: "cf", Type: "dns_record", Name: "cdn.example.com", Metadata: map[string]string{"type": "CNAME", "values": "d111111abcdef8.cloudfront.net"}},
		{ID: "site", Type: "dns_record", Name: "static.example.com", Metadata: map[string]string{"type": "ALIAS", "values": "s3-website-us-east-1.amazonaws.com."}},
		{ID: "txt", Type: "dns_record", Name: "example.com", Metadata: map[string]string{"type": "TXT", "values": "v=spf1 -all"}},
		{ID: "arn:lb", Type: "load_balancer", Domain: "App-LB-1234567890.us-east-1.elb.amazonaws.com"},
		{ID: "static.example.com", Type: "s3_bucket"},
	}
	store := &fakeDNSTargetStore{}
	stampDNSTakeoverTargets(t.Context(), store, fakeConnectorList{}, connector.Connector{ID: "self"}, records, false, now)
	assert.Equal(t, "live", records[0].Metadata["takeover_target"])
	assert.Equal(t, "missing", records[1].Metadata["takeover_target"], "a distribution no inventory resource holds")
	assert.Equal(t, "live", records[2].Metadata["takeover_target"])
	assert.Equal(t, "none", records[3].Metadata["takeover_target"])
	assert.Equal(t, []string{"static.example.com"}, store.got.Buckets)
}

// An inventory read that fails leaves every joined record unknown; a record
// only the hostname pattern judges keeps its verdict.
func TestStampDNSTakeoverTargets_UnreadInventoryIsUnknown(t *testing.T) {
	records := []asset.Asset{
		{ID: "cf", Type: "dns_record", Name: "cdn.example.com", Metadata: map[string]string{"type": "CNAME", "values": "d111111abcdef8.cloudfront.net"}},
		{ID: "heroku", Type: "dns_record", Name: "old.example.com", Metadata: map[string]string{"type": "CNAME", "values": "old-app.herokuapp.com"}},
	}
	stampDNSTakeoverTargets(t.Context(), &fakeDNSTargetStore{err: errors.New("clickhouse down")}, fakeConnectorList{}, connector.Connector{ID: "self"}, records, false, time.Now())
	assert.Equal(t, "unknown", records[0].Metadata["takeover_target"])
	assert.Equal(t, "none", records[1].Metadata["takeover_target"])
}

// The id a routing-policy group's record sets used to share is retired once,
// on proof, even on a partial sweep — and never when it is still collected or
// was stored under another type.
func TestReconcileDeletions_RetiresSupersededRecordIDs(t *testing.T) {
	legacy := "/hostedzone/Z1/A/api.example.com"
	stored := map[string]connector.StoredAssetHash{
		legacy:              {AssetType: "dns_record", Region: "global"},
		legacy + "/blue":    {AssetType: "dns_record", Region: "global"},
		"still-collected":   {AssetType: "dns_record", Region: "global"},
		"stored-as-another": {AssetType: "dns_zone", Region: "global"},
	}
	for _, partial := range []bool{false, true} {
		res := collect.Result{Partial: partial, Assets: []asset.Asset{{ID: legacy + "/blue"}, {ID: "still-collected"}}, Superseded: []collect.TerminalAsset{
			{ID: legacy, AssetType: "dns_record", Region: "global"},
			{ID: "still-collected", AssetType: "dns_record", Region: "global"},
			{ID: "stored-as-another", AssetType: "dns_record", Region: "global"},
			{ID: "never-stored", AssetType: "dns_record", Region: "global"},
		}}
		store, findings := &delStore{}, &resolveRecorder{}
		reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)
		assert.Equal(t, []string{legacy}, store.recorded, "partial=%t", partial)
	}
	require.Empty(t, supersededIDs(stored, collect.Result{}), "no proof, no retirement")
}

// Past the deletion cap, proven ids wait for durable confirmation like any
// large deletion set.
func TestWithProvenDeletions_RespectsTheCap(t *testing.T) {
	ids := make([]string, deletionCap+1)
	for i := range ids {
		ids[i] = "id-" + string(rune('a'+i%26)) + time.Duration(i).String()
	}
	d := withProvenDeletions(deletionDecision{}, ids)
	require.Nil(t, d.Deleted)
	require.Equal(t, len(ids), d.Refused)
	require.Len(t, d.Candidates, len(ids))

	d = withProvenDeletions(deletionDecision{Candidates: []string{"x"}, Deleted: []string{"x"}}, []string{"x", "y"})
	require.Equal(t, []string{"x", "y"}, d.Deleted, "an id already a candidate is not counted twice")
}
