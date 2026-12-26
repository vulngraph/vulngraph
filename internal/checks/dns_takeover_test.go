package checks

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func dnsRecord(provider asset.Provider, name, kind, values string, extra ...string) asset.Asset {
	md := map[string]string{"type": kind, "values": values}
	for i := 0; i+1 < len(extra); i += 2 {
		md[extra[i]] = extra[i+1]
	}
	return asset.Asset{ID: name + "/" + kind, Name: name, Type: "dns_record", Provider: provider, Metadata: md}
}

// holdings answers from a fixed table; a target it does not list is unseen.
func holdings(m map[DNSTarget]Holding) func(DNSTarget) Holding {
	return func(t DNSTarget) Holding { return m[t] }
}

// TestDNSTakeover_InventoryJoin: every inventory-joined target class passes
// while its target exists, fires when it is gone, and is unknown — neither a
// finding nor clean — when the inventory cannot say.
func TestDNSTakeover_InventoryJoin(t *testing.T) {
	const ip = "203.0.113.10"
	alb := "app-lb-1234567890.us-east-1.elb.amazonaws.com"
	nlb := "net-lb-0123456789abcdef.elb.eu-west-1.amazonaws.com"
	dist := "d111111abcdef8.cloudfront.net"
	ipT := DNSTarget{Kind: TargetIP, Key: ip}
	albT := DNSTarget{Kind: TargetLoadBalancer, Key: alb}
	nlbT := DNSTarget{Kind: TargetLoadBalancer, Key: nlb}
	distT := DNSTarget{Kind: TargetCloudFront, Key: dist}
	siteT := DNSTarget{Kind: TargetBucket, Key: "static.example.com"}
	assetsT := DNSTarget{Kind: TargetBucket, Key: "example-assets"}

	tests := []struct {
		name      string
		record    asset.Asset
		held      map[DNSTarget]Holding
		nilLookup bool
		violates  bool
		evaluable bool
	}{
		{"A to a live Elastic IP passes", dnsRecord(asset.ProviderAWS, "app.example.com", "A", ip), map[DNSTarget]Holding{ipT: HoldingLive}, false, false, true},
		{"A to an IP an inventoried resource let go is a risk", dnsRecord(asset.ProviderAWS, "app.example.com", "A", ip), map[DNSTarget]Holding{ipT: HoldingGone}, false, true, true},
		{"A to an IP outside the accounts read is unknown", dnsRecord(asset.ProviderAWS, "app.example.com", "A", ip), nil, false, false, false},
		{"A to an IP whose holder cannot be vouched for is unknown", dnsRecord(asset.ProviderAWS, "app.example.com", "A", ip), map[DNSTarget]Holding{ipT: HoldingUnknown}, false, false, false},
		{"A to a private IP is not a takeover target", dnsRecord(asset.ProviderAWS, "db.example.com", "A", "10.0.0.5"), nil, false, false, true},
		{"one gone address of several is a risk", dnsRecord(asset.ProviderAWS, "app.example.com", "A", ip+",198.51.100.7"), map[DNSTarget]Holding{ipT: HoldingLive, {Kind: TargetIP, Key: "198.51.100.7"}: HoldingGone}, false, true, true},
		{"CNAME to an instance's public DNS name joins its IP", dnsRecord(asset.ProviderAWS, "app.example.com", "CNAME", "ec2-203-0-113-10.compute-1.amazonaws.com"), map[DNSTarget]Holding{ipT: HoldingGone}, false, true, true},
		{"alias to a live load balancer passes", dnsRecord(asset.ProviderAWS, "www.example.com", "ALIAS", "dualstack."+alb+"."), map[DNSTarget]Holding{albT: HoldingLive}, false, false, true},
		{"alias to a deleted load balancer is a risk", dnsRecord(asset.ProviderAWS, "www.example.com", "ALIAS", "dualstack."+alb+"."), map[DNSTarget]Holding{albT: HoldingGone}, false, true, true},
		{"CNAME to a network load balancer no one holds is a risk", dnsRecord(asset.ProviderAWS, "api.example.com", "CNAME", nlb), nil, false, true, true},
		{"CNAME to a live network load balancer passes", dnsRecord(asset.ProviderAWS, "api.example.com", "CNAME", nlb), map[DNSTarget]Holding{nlbT: HoldingLive}, false, false, true},
		{"alias to an S3 website endpoint with a live bucket passes", dnsRecord(asset.ProviderAWS, "static.example.com", "ALIAS", "s3-website-us-east-1.amazonaws.com."), map[DNSTarget]Holding{siteT: HoldingLive}, false, false, true},
		{"alias to an S3 website endpoint with no bucket is a risk", dnsRecord(asset.ProviderAWS, "static.example.com", "ALIAS", "s3-website-us-east-1.amazonaws.com."), nil, false, true, true},
		{"CNAME to a regional bucket endpoint, bucket alive", dnsRecord(asset.ProviderAWS, "cdn.example.com", "CNAME", "example-assets.s3.eu-central-1.amazonaws.com"), map[DNSTarget]Holding{assetsT: HoldingLive}, false, false, true},
		{"CNAME to a website bucket endpoint, bucket gone", dnsRecord(asset.ProviderAWS, "cdn.example.com", "CNAME", "example-assets.s3-website.eu-central-1.amazonaws.com"), map[DNSTarget]Holding{assetsT: HoldingGone}, false, true, true},
		{"CNAME to a live CloudFront distribution passes", dnsRecord(asset.ProviderAWS, "www.example.com", "CNAME", dist), map[DNSTarget]Holding{distT: HoldingLive}, false, false, true},
		{"CNAME to a CloudFront distribution no one holds is a risk", dnsRecord(asset.ProviderAWS, "www.example.com", "CNAME", dist), nil, false, true, true},
		{"Cloudflare CNAME to a live distribution passes", dnsRecord(asset.ProviderCloudflare, "www.example.com", "CNAME", dist), map[DNSTarget]Holding{distT: HoldingLive}, false, false, true},
		{"GCP A to a released address is a risk", dnsRecord(asset.ProviderGCP, "app.example.com", "A", ip), map[DNSTarget]Holding{ipT: HoldingGone}, false, true, true},
		{"an unreadable inventory leaves a joined record unknown", dnsRecord(asset.ProviderAWS, "www.example.com", "CNAME", dist), nil, true, false, false},
		{"a record in a zone read in part is unknown", dnsRecord(asset.ProviderAWS, "www.example.com", "CNAME", dist, asset.MetaZoneRead, asset.RecordsReadPartial), nil, false, false, false},
		{"a pattern-only record in a zone read in part is unknown", dnsRecord(asset.ProviderAWS, "old.example.com", "CNAME", "old-app.herokuapp.com", asset.MetaZoneRead, asset.RecordsReadPartial), nil, false, false, false},
		{"a third-party platform still matches on its hostname", dnsRecord(asset.ProviderAWS, "old.example.com", "CNAME", "old-app.herokuapp.com"), nil, true, true, true},
		{"a CNAME to an unlisted host is clean", dnsRecord(asset.ProviderAWS, "www.example.com", "CNAME", "origin.example.net"), nil, false, false, true},
	}
	checkFor := map[asset.Provider]string{
		asset.ProviderAWS: "dns-cname-takeover-risk", asset.ProviderGCP: "gcp-dns-cname-takeover-risk", asset.ProviderCloudflare: "cloudflare-dns-cname-takeover-risk",
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookup := holdings(tt.held)
			if tt.nilLookup {
				lookup = nil
			}
			assets := []asset.Asset{tt.record}
			StampDNSTakeoverTargets(assets, lookup)
			c := mustCheck(t, checkFor[tt.record.Provider])
			require.True(t, c.AppliesTo(assets[0]))
			require.Equal(t, tt.violates, c.Violates(assets[0]), "violates")
			require.Equal(t, tt.evaluable, c.Evaluable(assets[0]), "evaluable")
		})
	}
}

// A finding the inventory decided says so, and names the gone target.
func TestDNSTakeover_FindingNamesTheGoneTarget(t *testing.T) {
	assets := []asset.Asset{dnsRecord(asset.ProviderAWS, "app.example.com", "A", "203.0.113.10")}
	StampDNSTakeoverTargets(assets, holdings(map[DNSTarget]Holding{{Kind: TargetIP, Key: "203.0.113.10"}: HoldingGone}))
	f, ok := mustCheck(t, "dns-cname-takeover-risk").eval(assets[0], fixedTime)
	require.True(t, ok)
	require.Contains(t, f.Title, "no longer exists")
	require.Equal(t, "203.0.113.10", f.Metadata["missing_targets"])
}

// A record stored before the verdict existed is not evaluable: its silence
// must not close an open finding.
func TestDNSTakeover_UnstampedRecordIsNotEvaluable(t *testing.T) {
	for _, id := range []string{"dns-cname-takeover-risk", "dns-wildcard-cname-takeover-risk", "gcp-dns-cname-takeover-risk", "cloudflare-dns-cname-takeover-risk"} {
		c := mustCheck(t, id)
		rec := dnsRecord(c.Provider, "www.example.com", "CNAME", "d111111abcdef8.cloudfront.net")
		if id == "dns-wildcard-cname-takeover-risk" {
			rec.Name = "*.example.com"
		}
		require.False(t, c.Evaluable(rec), id)
		require.False(t, c.Violates(rec), id)
	}
}

func TestDNSRecordTargets(t *testing.T) {
	tests := []struct {
		record asset.Asset
		want   []DNSTarget
	}{
		{dnsRecord(asset.ProviderAWS, "a.example.com", "A", "203.0.113.10, 10.1.2.3,100.64.0.1"), []DNSTarget{{TargetIP, "203.0.113.10"}}},
		{dnsRecord(asset.ProviderAWS, "a.example.com", "AAAA", "2001:db8::1,fd00::1"), []DNSTarget{{TargetIP, "2001:db8::1"}}},
		{dnsRecord(asset.ProviderAWS, "w.example.com", "ALIAS", "DualStack.My-LB-1.us-east-1.elb.amazonaws.com."), []DNSTarget{{TargetLoadBalancer, "my-lb-1.us-east-1.elb.amazonaws.com"}}},
		{dnsRecord(asset.ProviderAWS, "w.example.com", "CNAME", "internal-my-lb-1.eu-west-1.elb.amazonaws.com"), []DNSTarget{{TargetLoadBalancer, "internal-my-lb-1.eu-west-1.elb.amazonaws.com"}}},
		{dnsRecord(asset.ProviderAWS, "s.example.com", "CNAME", "my.bucket.s3.amazonaws.com"), []DNSTarget{{TargetBucket, "my.bucket"}}},
		{dnsRecord(asset.ProviderAWS, "s.example.com", "CNAME", "bucket.s3-us-west-2.amazonaws.com"), []DNSTarget{{TargetBucket, "bucket"}}},
		{dnsRecord(asset.ProviderAWS, "s.example.com", "CNAME", "bucket.s3.dualstack.ap-southeast-2.amazonaws.com"), []DNSTarget{{TargetBucket, "bucket"}}},
		{dnsRecord(asset.ProviderAWS, "Site.Example.com", "ALIAS", "s3-website.eu-central-1.amazonaws.com."), []DNSTarget{{TargetBucket, "site.example.com"}}},
		{dnsRecord(asset.ProviderAWS, "s.example.com", "CNAME", "ap-111122223333.s3-accesspoint.us-east-1.amazonaws.com"), nil},
		{dnsRecord(asset.ProviderAWS, "c.example.com", "CNAME", "d111111abcdef8.cloudfront.net."), []DNSTarget{{TargetCloudFront, "d111111abcdef8.cloudfront.net"}}},
		{dnsRecord(asset.ProviderAWS, "e.example.com", "CNAME", "ec2-198-51-100-7.eu-west-1.compute.amazonaws.com"), []DNSTarget{{TargetIP, "198.51.100.7"}}},
		{dnsRecord(asset.ProviderAWS, "t.example.com", "TXT", "203.0.113.10"), nil},
		{dnsRecord(asset.ProviderAWS, "h.example.com", "CNAME", "old-app.herokuapp.com"), nil},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, DNSRecordTargets(tt.record), tt.record.Metadata["values"])
	}
}

// The checks read the verdict by its literal key (keyscan derives from
// literals); this pins it to the constant the stamp writes.
func TestDNSTakeover_VerdictLiteralsMatch(t *testing.T) {
	require.Equal(t, "takeover_target", metaTakeoverTarget)
	require.Equal(t, "missing", takeoverMissing)
	require.Equal(t, "unknown", takeoverUnknown)
	require.Equal(t, "none", takeoverNone)
}
