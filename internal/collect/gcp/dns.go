package gcp

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"google.golang.org/api/dns/v1"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

type dnsAPI interface {
	ListZones(ctx context.Context, projectID string) ([]*dns.ManagedZone, error)
	ListRecords(ctx context.Context, projectID, zone string) ([]*dns.ResourceRecordSet, error)
}

type gcpDNSClient struct {
	svc *dns.Service
}

func (c *gcpDNSClient) ListZones(ctx context.Context, projectID string) ([]*dns.ManagedZone, error) {
	var zones []*dns.ManagedZone
	call := c.svc.ManagedZones.List(projectID)
	if err := call.Pages(ctx, func(page *dns.ManagedZonesListResponse) error {
		zones = append(zones, page.ManagedZones...)
		return nil
	}); err != nil {
		return nil, err
	}
	return zones, nil
}

func (c *gcpDNSClient) ListRecords(ctx context.Context, projectID, zone string) ([]*dns.ResourceRecordSet, error) {
	var records []*dns.ResourceRecordSet
	call := c.svc.ResourceRecordSets.List(projectID, zone)
	if err := call.Pages(ctx, func(page *dns.ResourceRecordSetsListResponse) error {
		records = append(records, page.Rrsets...)
		return nil
	}); err != nil {
		return nil, err
	}
	return records, nil
}

// gcpDNSInventory is one project's Cloud DNS read. Superseded maps each id
// the records were stored under before their id carried the record type
// (legacyRecordID) to the ids that replace it: each old id names nothing any
// more, so the sync worker retires the stored one and carries its findings'
// suppressions and alert episodes to the new ids (collect.Result.Superseded).
type gcpDNSInventory struct {
	Assets     []asset.Asset
	Edges      []asset.Edge
	Superseded map[string][]string
}

// terminal is Superseded as the sync worker's proof (collect.Result.Superseded),
// in id order. Each stored legacy id retires on any sweep, partial too; a
// project with more of them than the sync's deletion cap retires them over
// later sweeps once the cap's durable confirmation holds, its findings
// already carried to the new ids.
func (inv gcpDNSInventory) terminal() []collect.TerminalAsset {
	out := make([]collect.TerminalAsset, 0, len(inv.Superseded))
	for _, id := range slices.Sorted(maps.Keys(inv.Superseded)) {
		out = append(out, collect.TerminalAsset{ID: id, AssetType: "dns_record", Region: "global", ReplacedBy: inv.Superseded[id]})
	}
	return out
}

// recordID is a record set's asset id. A record set is identified by its name
// AND type (an A and an AAAA, or a TXT, at one name are separate sets), so
// both are in the id, as in Route 53's.
func recordID(projectID, zone, rrType, name string) string {
	return fmt.Sprintf("%s/dns/%s/%s/%s", projectID, zone, rrType, name)
}

// legacyRecordID is the id a record set was stored under before recordID: the
// name alone, so the sets sharing a name overwrote one another. It never
// equals a recordID (a DNS name holds no "/").
func legacyRecordID(projectID, zone, name string) string {
	return fmt.Sprintf("%s/dns/%s/%s", projectID, zone, name)
}

func collectGCPDNS(ctx context.Context, client dnsAPI, projectID string, now time.Time) (gcpDNSInventory, error) {
	zones, err := client.ListZones(ctx, projectID)
	if err != nil {
		return gcpDNSInventory{}, fmt.Errorf("collectGCPDNS: list zones: %w", err)
	}

	var inv gcpDNSInventory
	for _, zone := range zones {
		zoneAssetID := fmt.Sprintf("gcp-zone:%s/%s", projectID, zone.Name)
		zoneName := strings.TrimSuffix(zone.DnsName, ".")
		inv.Assets = append(inv.Assets, asset.Asset{
			Type:         "dns_zone",
			ID:           zoneAssetID,
			Name:         zoneName,
			Provider:     asset.ProviderGCP,
			Region:       "global",
			AccountID:    projectID,
			Metadata:     zoneMetadata(zone),
			DiscoveredAt: now,
			LastSeen:     now,
		})

		records, err := client.ListRecords(ctx, projectID, zone.Name)
		if err != nil {
			return gcpDNSInventory{}, fmt.Errorf("collectGCPDNS: list records zone %s: %w", zone.Name, err)
		}
		for _, rr := range records {
			name := strings.TrimSuffix(rr.Name, ".")
			id := recordID(projectID, zone.Name, rr.Type, rr.Name)
			if inv.Superseded == nil {
				inv.Superseded = map[string][]string{}
			}
			legacy := legacyRecordID(projectID, zone.Name, rr.Name)
			inv.Superseded[legacy] = append(inv.Superseded[legacy], id)
			inv.Assets = append(inv.Assets, asset.Asset{
				ID:        id,
				Name:      name,
				Type:      "dns_record",
				Provider:  asset.ProviderGCP,
				Region:    "global",
				AccountID: projectID,
				Domain:    name,
				Metadata: map[string]string{
					"zone":    zone.Name,
					"type":    rr.Type,
					"ttl":     fmt.Sprintf("%d", rr.Ttl),
					"values":  strings.Join(rr.Rrdatas, ","),
					"private": fmt.Sprintf("%t", zone.Visibility == "private"),
				},
				DiscoveredAt: now,
				LastSeen:     now,
			})
			inv.Edges = append(inv.Edges, asset.Edge{
				SrcID:    id,
				SrcType:  "dns_record",
				DstID:    zoneAssetID,
				DstType:  "dns_zone",
				EdgeType: "member_of_zone",
			})
		}
	}
	return inv, nil
}

// newDNSClient builds a Cloud DNS client using Application Default Credentials:
// the pod's Workload-Identity service account in GKE, gcloud ADC in
// local dev. No key is stored on the connector.
func newDNSClient(ctx context.Context) (*gcpDNSClient, error) {
	svc, err := dns.NewService(ctx, clientOptions(ctx)...)
	if err != nil {
		return nil, fmt.Errorf("newDNSClient: %w", err)
	}
	return &gcpDNSClient{svc: svc}, nil
}

// zoneMetadata records a managed zone's DNSSEC posture (CIS GCP 3.3-3.5)
// alongside its identity. On a public zone the API omits dnssecConfig when
// every field is at its default, and the default state is off, so a public
// zone read without one is observed off. Private zones cannot use DNSSEC and
// get no state. The key algorithms are those defaultKeySpecs names for each
// key type, comma-joined.
func zoneMetadata(zone *dns.ManagedZone) map[string]string {
	// A record listing error fails the whole collection, so a zone that is
	// returned had every record read.
	md := map[string]string{"zone_id": zone.Name, "provider": "gcp", "visibility": zone.Visibility, asset.MetaRecordsRead: asset.RecordsReadComplete}
	if zone.Visibility == "" {
		md["visibility"] = "public" // the API default for a managed zone
	}
	if zone.DnssecConfig == nil && md["visibility"] == "public" {
		md["dnssec_state"] = "off"
	}
	if c := zone.DnssecConfig; c != nil {
		md["dnssec_state"] = c.State
		var ksk, zsk []string
		for _, spec := range c.DefaultKeySpecs {
			if spec == nil {
				continue
			}
			switch spec.KeyType {
			case "keySigning":
				ksk = append(ksk, strings.ToLower(spec.Algorithm))
			case "zoneSigning":
				zsk = append(zsk, strings.ToLower(spec.Algorithm))
			}
		}
		md["dnssec_ksk_algorithms"] = strings.Join(ksk, ",")
		md["dnssec_zsk_algorithms"] = strings.Join(zsk, ",")
	}
	return md
}
