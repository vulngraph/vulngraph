package aws

import (
	"context"
	"fmt"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// fakeRoute53 returns one zone and paginated record sets, recording the
// pagination markers it was called with so the test can assert both
// StartRecordName AND StartRecordType are threaded (paging on the name alone
// can skip or repeat record sets that share a name across types).
type fakeRoute53 struct {
	recordPages []*route53.ListResourceRecordSetsOutput
	call        int
	gotNames    []string
	gotTypes    []r53types.RRType
	// logged are the zone IDs ListQueryLoggingConfigs reports; logErr fails it.
	logged []string
	logErr error
}

func (f *fakeRoute53) ListQueryLoggingConfigs(context.Context, *route53.ListQueryLoggingConfigsInput, ...func(*route53.Options)) (*route53.ListQueryLoggingConfigsOutput, error) {
	if f.logErr != nil {
		return nil, f.logErr
	}
	out := &route53.ListQueryLoggingConfigsOutput{}
	for _, id := range f.logged {
		out.QueryLoggingConfigs = append(out.QueryLoggingConfigs, r53types.QueryLoggingConfig{HostedZoneId: awssdk.String(id)})
	}
	return out, nil
}

func (f *fakeRoute53) ListHostedZones(context.Context, *route53.ListHostedZonesInput, ...func(*route53.Options)) (*route53.ListHostedZonesOutput, error) {
	return &route53.ListHostedZonesOutput{
		HostedZones: []r53types.HostedZone{{
			Id:     awssdk.String("/hostedzone/Z1"),
			Name:   awssdk.String("example.com."),
			Config: &r53types.HostedZoneConfig{PrivateZone: false},
		}},
	}, nil
}

func (f *fakeRoute53) ListResourceRecordSets(_ context.Context, in *route53.ListResourceRecordSetsInput, _ ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error) {
	f.gotNames = append(f.gotNames, awssdk.ToString(in.StartRecordName))
	f.gotTypes = append(f.gotTypes, in.StartRecordType)
	out := f.recordPages[f.call]
	f.call++
	return out, nil
}

// fakeRoute53TwoZones returns two zones; ListResourceRecordSets errors for the
// first zone and succeeds for the second, so the test can assert one zone's
// record failure does not sink the whole collector (and hence the account sync).
type fakeRoute53TwoZones struct {
	errZoneID string
}

func (f *fakeRoute53TwoZones) ListQueryLoggingConfigs(context.Context, *route53.ListQueryLoggingConfigsInput, ...func(*route53.Options)) (*route53.ListQueryLoggingConfigsOutput, error) {
	return &route53.ListQueryLoggingConfigsOutput{}, nil
}

func (f *fakeRoute53TwoZones) ListHostedZones(context.Context, *route53.ListHostedZonesInput, ...func(*route53.Options)) (*route53.ListHostedZonesOutput, error) {
	return &route53.ListHostedZonesOutput{
		HostedZones: []r53types.HostedZone{
			{Id: awssdk.String("/hostedzone/Zbad"), Name: awssdk.String("bad.com."), Config: &r53types.HostedZoneConfig{PrivateZone: false}},
			{Id: awssdk.String("/hostedzone/Zgood"), Name: awssdk.String("good.com."), Config: &r53types.HostedZoneConfig{PrivateZone: false}},
		},
	}, nil
}

func (f *fakeRoute53TwoZones) ListResourceRecordSets(_ context.Context, in *route53.ListResourceRecordSetsInput, _ ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error) {
	if awssdk.ToString(in.HostedZoneId) == f.errZoneID {
		return nil, fmt.Errorf("AccessDenied: not authorized to list records for this zone")
	}
	return &route53.ListResourceRecordSetsOutput{
		ResourceRecordSets: []r53types.ResourceRecordSet{{
			Name: awssdk.String("www.good.com."), Type: r53types.RRTypeA,
			ResourceRecords: []r53types.ResourceRecord{{Value: awssdk.String("9.9.9.9")}},
		}},
	}, nil
}

// TestRoute53Retryer_WidensBeyondSDKDefault pins the fix for a
// regression: fanning out route53ZoneConcurrency zones with the SDK's default
// 3-attempt retryer reliably tripped Route53's real account-level throttle
// (5 req/s, far tighter than S3's) and permanently skipped zones on
// an account with many of them. The retryer must widen both knobs, not just one — a wider
// MaxAttempts with the default 20s MaxBackoff cap still exhausts too fast
// under sustained throttling, and a wider MaxBackoff with the default 3
// attempts never gets to use it.
func TestRoute53Retryer_WidensBeyondSDKDefault(t *testing.T) {
	var opts route53.Options
	route53Retryer()(&opts)
	require.NotNil(t, opts.Retryer)

	std, ok := opts.Retryer.(*retry.Standard)
	require.True(t, ok, "expected a *retry.Standard so MaxAttempts is inspectable")
	require.Greater(t, std.MaxAttempts(), retry.DefaultMaxAttempts,
		"must exceed the SDK's default 3 attempts — that default is what exhausted after triggering Route53's own throttle")
}

// TestRoute53Retryer_SurvivesAmbientMaxAttempts pins a gap in the retryer
// wiring above: route53.New (run by NewFromConfig right after
// every functional option) calls finalizeRetryMaxAttempts, which — only when
// Options.RetryMaxAttempts != 0 — wraps whatever Retryer is already set in
// retry.AddWithMaxAttempts, silently overriding route53Retryer's 8 back down
// to that ambient value. RetryMaxAttempts resolves from AWS_MAX_ATTEMPTS (or
// a shared-config max_attempts) — exactly what this package's own
// noNetworkCfg test helper sets (to 1, for a different reason: fast-failing
// unit tests), proving the mechanism is real, not hypothetical. This test
// drives the REAL route53.NewFromConfig construction path (unlike the test
// above, which only calls route53Retryer against a bare Options{} and so
// cannot see finalizeRetryMaxAttempts run at all) with AWS_MAX_ATTEMPTS set,
// and asserts the widened retryer survives intact.
func TestRoute53Retryer_SurvivesAmbientMaxAttempts(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")

	awsCfg, err := baseConfig(context.Background(), map[string]string{
		"region": "eu-west-1", "aws_access_key_id": "test", "aws_secret_access_key": "test",
	})
	require.NoError(t, err)
	require.EqualValues(t, 1, awsCfg.RetryMaxAttempts, "sanity: the ambient env var did resolve onto the loaded config")

	client := route53.NewFromConfig(awsCfg, route53Retryer())
	std, ok := client.Options().Retryer.(*retry.Standard)
	require.True(t, ok,
		"the real client's Retryer must still be our *retry.Standard — a retry.withMaxAttempts wrapper here means "+
			"finalizeRetryMaxAttempts silently overrode it back down to the ambient AWS_MAX_ATTEMPTS value")
	require.Equal(t, 8, std.MaxAttempts())
}

// One zone's record listing failing must not discard the other zones' records or
// error the whole collector — that would sink the entire account sync (fixed).
func TestCollectDNSRecords_SkipsZoneOnRecordError(t *testing.T) {
	fake := &fakeRoute53TwoZones{errZoneID: "/hostedzone/Zbad"}
	var inv route53Inventory
	var err error
	reasons := notedReasons(t.Context(), func(ctx context.Context) {
		inv, err = collectDNSRecords(ctx, fake, "acct-1", time.Now())
	})
	assets := inv.Assets
	require.NoError(t, err, "a per-zone record error is skipped, not fatal")
	require.True(t, inv.Partial, "a per-zone record failure must flag partial so the account isn't read as having deleted those records")
	require.Len(t, reasons, 1)
	require.Contains(t, reasons[0], "route53 record sets not fully read (/hostedzone/Zbad): ", "the note names the zone whose records were not read")

	var gotRecord, gotBadZone, gotGoodZone bool
	for _, a := range assets {
		switch {
		case a.Type == "dns_record" && a.Name == "www.good.com":
			gotRecord = true
		case a.Type == "dns_zone" && a.Metadata["zone_id"] == "/hostedzone/Zbad":
			gotBadZone = true // zone asset still emitted even though its records failed
			require.Equal(t, asset.RecordsReadPartial, a.Metadata[asset.MetaRecordsRead], "a zone whose listing failed says its records were not read")
		case a.Type == "dns_zone" && a.Metadata["zone_id"] == "/hostedzone/Zgood":
			gotGoodZone = true
			require.Equal(t, asset.RecordsReadComplete, a.Metadata[asset.MetaRecordsRead])
		}
	}
	require.True(t, gotRecord, "the healthy zone's records are still collected")
	require.True(t, gotBadZone, "the failing zone is still inventoried as a zone")
	require.True(t, gotGoodZone)
}

func TestDecodeRoute53Name(t *testing.T) {
	for in, want := range map[string]string{
		`\052.ap8q5m35.example.com`: "*.ap8q5m35.example.com",
		`a\100b.example.com`:        "a@b.example.com",
		"plain.example.com":         "plain.example.com",
		`trailing\05`:               `trailing\05`,
		`not\999octal`:              `not\999octal`,
		`end\`:                      `end\`,
	} {
		require.Equal(t, want, decodeRoute53Name(in), in)
	}
}

// Route 53 returns a wildcard record as \052.…; the name, domain and values a
// person and the takeover checks read are decoded, while the id keeps the
// returned name so the record's identity, and its findings, do not move.
func TestCollectDNSRecords_DecodesEscapedNames(t *testing.T) {
	fake := &fakeRoute53{recordPages: []*route53.ListResourceRecordSetsOutput{{
		ResourceRecordSets: []r53types.ResourceRecordSet{{
			Name: awssdk.String(`\052.app.example.com.`), Type: r53types.RRTypeCname,
			ResourceRecords: []r53types.ResourceRecord{{Value: awssdk.String(`\052.target.example.net`)}},
		}},
	}}}
	inv, err := collectDNSRecords(context.Background(), fake, "123456789012", time.Now())
	require.NoError(t, err)
	rec := inv.Assets[1]
	require.Equal(t, "*.app.example.com", rec.Name)
	require.Equal(t, "*.app.example.com", rec.Domain)
	require.Equal(t, "*.target.example.net", rec.Metadata["values"])
	require.Equal(t, `/hostedzone/Z1/CNAME/\052.app.example.com`, rec.ID)
}

func TestCollectDNSRecords_PaginatesWithNameAndType(t *testing.T) {
	fake := &fakeRoute53{
		recordPages: []*route53.ListResourceRecordSetsOutput{
			{
				ResourceRecordSets: []r53types.ResourceRecordSet{{
					Name: awssdk.String("a.example.com."), Type: r53types.RRTypeA,
					ResourceRecords: []r53types.ResourceRecord{{Value: awssdk.String("1.2.3.4")}},
				}},
				IsTruncated:    true,
				NextRecordName: awssdk.String("b.example.com."),
				NextRecordType: r53types.RRTypeCname,
			},
			{
				ResourceRecordSets: []r53types.ResourceRecordSet{{
					Name: awssdk.String("b.example.com."), Type: r53types.RRTypeCname,
					ResourceRecords: []r53types.ResourceRecord{{Value: awssdk.String("target.example.net")}},
				}},
			},
		},
	}

	inv, err := collectDNSRecords(context.Background(), fake, "123456789012", time.Now())
	require.NoError(t, err)
	require.False(t, inv.Partial)
	assets, edges := inv.Assets, inv.Edges
	// 2 dns_record assets + 1 dns_zone asset
	require.Len(t, assets, 3)
	require.Len(t, edges, 2)

	// Second call must carry BOTH markers from the first page's Next* fields.
	require.Equal(t, 2, fake.call)
	require.Equal(t, "b.example.com.", fake.gotNames[1])
	require.Equal(t, r53types.RRTypeCname, fake.gotTypes[1])

	// assets[0] is the dns_zone; dns_records follow.
	require.Equal(t, "dns_zone", assets[0].Type)
	require.Equal(t, "aws-zone:/hostedzone/Z1", assets[0].ID)
	require.Equal(t, "dns_record", assets[1].Type)
	require.Equal(t, "1.2.3.4", assets[1].Metadata["values"])
	require.Equal(t, "target.example.net", assets[2].Metadata["values"])
	require.Equal(t, "member_of_zone", edges[0].EdgeType)
	require.Equal(t, "aws-zone:/hostedzone/Z1", edges[0].DstID)
}

func TestCollectDNSRecordsStampsZoneQueryLogging(t *testing.T) {
	zone := func(assets []asset.Asset) asset.Asset {
		for _, a := range assets {
			if a.Type == "dns_zone" {
				return a
			}
		}
		t.Fatal("no dns_zone asset")
		return asset.Asset{}
	}
	page := func() []*route53.ListResourceRecordSetsOutput {
		return []*route53.ListResourceRecordSetsOutput{{}}
	}

	got, err := collectDNSRecords(context.Background(), &fakeRoute53{recordPages: page(), logged: []string{"Z1"}}, "111", time.Now())
	require.NoError(t, err)
	require.Equal(t, "true", zone(got.Assets).Metadata["query_logging"], "the listing's bare zone ID matches the prefixed one")
	require.Equal(t, "false", zone(got.Assets).Metadata["private_zone"])

	got, err = collectDNSRecords(context.Background(), &fakeRoute53{recordPages: page()}, "111", time.Now())
	require.NoError(t, err)
	require.Equal(t, "false", zone(got.Assets).Metadata["query_logging"])

	got, err = collectDNSRecords(context.Background(), &fakeRoute53{recordPages: page(), logErr: fmt.Errorf("AccessDenied")}, "111", time.Now())
	require.NoError(t, err, "query logging is one fact, not the zone inventory")
	require.NotContains(t, zone(got.Assets).Metadata, "query_logging", "an unread listing is unknown, never unlogged")
}

// The record sets of a routing-policy group share name and type; each one's
// set identifier ends its id, so none overwrites another and every set is
// checked. A record without one keeps its id, and the id the group's sets
// used to share is reported superseded so the sync retires it.
func TestCollectDNSRecords_SetIdentifiersDoNotCollide(t *testing.T) {
	set := func(id, value string) r53types.ResourceRecordSet {
		return r53types.ResourceRecordSet{
			Name: awssdk.String("api.example.com."), Type: r53types.RRTypeA, SetIdentifier: awssdk.String(id), Weight: awssdk.Int64(50),
			ResourceRecords: []r53types.ResourceRecord{{Value: awssdk.String(value)}},
		}
	}
	fake := &fakeRoute53{recordPages: []*route53.ListResourceRecordSetsOutput{{ResourceRecordSets: []r53types.ResourceRecordSet{
		set("blue", "203.0.113.10"), set("green", "203.0.113.11"),
		{Name: awssdk.String("www.example.com."), Type: r53types.RRTypeA, ResourceRecords: []r53types.ResourceRecord{{Value: awssdk.String("203.0.113.12")}}},
	}}}}
	inv, err := collectDNSRecords(context.Background(), fake, "123456789012", time.Now())
	require.NoError(t, err)
	ids := map[string]string{}
	for _, a := range inv.Assets {
		if a.Type == "dns_record" {
			require.NotContains(t, ids, a.ID, "two record sets share an id")
			ids[a.ID] = a.Metadata["values"]
		}
	}
	require.Equal(t, map[string]string{
		"/hostedzone/Z1/A/api.example.com/blue":  "203.0.113.10",
		"/hostedzone/Z1/A/api.example.com/green": "203.0.113.11",
		"/hostedzone/Z1/A/www.example.com":       "203.0.113.12",
	}, ids)
	require.Equal(t, []string{"/hostedzone/Z1/A/api.example.com"}, inv.Superseded)

	again, err := collectDNSRecords(context.Background(), &fakeRoute53{recordPages: fake.recordPages}, "123456789012", time.Now())
	require.NoError(t, err)
	for i := range inv.Assets {
		require.Equal(t, inv.Assets[i].ID, again.Assets[i].ID, "ids are stable from sweep to sweep")
	}
}

// A zone whose listing stops part way marks the records it did read, so the
// takeover checks leave them unknown instead of judging half a zone.
func TestCollectDNSRecords_PartialZoneMarksItsRecords(t *testing.T) {
	fake := &partialZoneRoute53{}
	inv, err := collectDNSRecords(context.Background(), fake, "123456789012", time.Now())
	require.NoError(t, err)
	require.True(t, inv.Partial)
	var records int
	for _, a := range inv.Assets {
		switch a.Type {
		case "dns_zone":
			require.Equal(t, asset.RecordsReadPartial, a.Metadata[asset.MetaRecordsRead])
		case "dns_record":
			records++
			require.Equal(t, asset.RecordsReadPartial, a.Metadata[asset.MetaZoneRead])
		}
	}
	require.Equal(t, 1, records, "the first page's record is kept")
}

// partialZoneRoute53 serves one page of a truncated listing, then fails.
type partialZoneRoute53 struct{ fakeRoute53 }

func (f *partialZoneRoute53) ListResourceRecordSets(context.Context, *route53.ListResourceRecordSetsInput, ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error) {
	f.call++
	if f.call > 1 {
		return nil, fmt.Errorf("Throttling: Rate exceeded")
	}
	return &route53.ListResourceRecordSetsOutput{
		ResourceRecordSets: []r53types.ResourceRecordSet{{
			Name: awssdk.String("a.example.com."), Type: r53types.RRTypeCname,
			ResourceRecords: []r53types.ResourceRecord{{Value: awssdk.String("d111111abcdef8.cloudfront.net")}},
		}},
		IsTruncated: true, NextRecordName: awssdk.String("b.example.com."), NextRecordType: r53types.RRTypeA,
	}, nil
}
