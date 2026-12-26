package gcp

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/api/dns/v1"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// The GCP collect hands the DNS proof to the sync worker: without it the old
// ids never retire and their findings stay open beside the new ones.
func TestCollectHandsDNSSupersededToTheResult(t *testing.T) {
	src, err := os.ReadFile("gcp.go")
	require.NoError(t, err)
	require.Contains(t, string(src), "result.Superseded = append(result.Superseded, dns.terminal()...)")
}

func TestZoneMetadata_DNSSEC(t *testing.T) {
	on := zoneMetadata(&dns.ManagedZone{Name: "z", Visibility: "public", DnssecConfig: &dns.ManagedZoneDnsSecConfig{
		State: "on",
		DefaultKeySpecs: []*dns.DnsKeySpec{
			{KeyType: "keySigning", Algorithm: "RSASHA1"},
			{KeyType: "zoneSigning", Algorithm: "ecdsap256sha256"},
			nil,
		},
	}})
	require.Equal(t, "on", on["dnssec_state"])
	require.Equal(t, "rsasha1", on["dnssec_ksk_algorithms"])
	require.Equal(t, "ecdsap256sha256", on["dnssec_zsk_algorithms"])
	require.Equal(t, "public", on["visibility"])

	bare := zoneMetadata(&dns.ManagedZone{Name: "z"})
	require.Equal(t, "public", bare["visibility"], "visibility defaults to public")
	require.Equal(t, "off", bare["dnssec_state"], "an omitted dnssecConfig on a public zone is the default, off")

	private := zoneMetadata(&dns.ManagedZone{Name: "p", Visibility: "private"})
	require.Equal(t, "private", private["visibility"])
	require.NotContains(t, private, "dnssec_state", "private zones have no DNSSEC to grade")
}

type fakeDNS struct {
	zones   []*dns.ManagedZone
	records map[string][]*dns.ResourceRecordSet
}

func (f fakeDNS) ListZones(context.Context, string) ([]*dns.ManagedZone, error) { return f.zones, nil }
func (f fakeDNS) ListRecords(_ context.Context, _, zone string) ([]*dns.ResourceRecordSet, error) {
	return f.records[zone], nil
}

// An A and an AAAA (and a TXT) at one name are separate record sets, so each
// is its own asset; the one id they used to share is superseded, once, so the
// stored row retires rather than lingering beside them.
func TestCollectGCPDNS_RecordIDCarriesType(t *testing.T) {
	client := fakeDNS{
		zones: []*dns.ManagedZone{{Name: "z", DnsName: "example.com."}},
		records: map[string][]*dns.ResourceRecordSet{"z": {
			{Name: "www.example.com.", Type: "A", Rrdatas: []string{"192.0.2.1"}},
			{Name: "www.example.com.", Type: "AAAA", Rrdatas: []string{"2001:db8::1"}},
			{Name: "www.example.com.", Type: "TXT", Rrdatas: []string{"v=spf1 -all"}},
		}},
	}
	inv, err := collectGCPDNS(t.Context(), client, "proj", time.Now())
	require.NoError(t, err)
	var ids []string
	for _, a := range inv.Assets {
		if a.Type == "dns_record" {
			ids = append(ids, a.ID)
			require.Equal(t, "www.example.com", a.Name)
		}
	}
	require.Equal(t, []string{
		"proj/dns/z/A/www.example.com.", "proj/dns/z/AAAA/www.example.com.", "proj/dns/z/TXT/www.example.com.",
	}, ids)
	require.Equal(t, map[string][]string{"proj/dns/z/www.example.com.": ids}, inv.Superseded,
		"the one id the three shared is superseded by all three")
	require.NotContains(t, ids, "proj/dns/z/www.example.com.", "a superseded id is never one a record is emitted under")
	require.Equal(t, []collect.TerminalAsset{{ID: "proj/dns/z/www.example.com.", AssetType: "dns_record", Region: "global", ReplacedBy: ids}},
		inv.terminal(), "the sync worker's proof names the type the stored row holds and the ids replacing it")
	require.Len(t, inv.Edges, 3)
	require.Equal(t, ids[1], inv.Edges[1].SrcID)
}
