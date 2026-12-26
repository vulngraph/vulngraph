package asset

import (
	"context"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// DNSPointer is one DNS record that resolves to an idle resource: a
// correlated dns_points_to edge from the record (correlate/rules.go, which
// matches a record's value to a live asset's public IP or domain).
type DNSPointer struct {
	RecordID string
	// Name is the record's name and RecordType its RR type (A, AAAA, CNAME,
	// ALIAS); both are empty when the record row was not found.
	Name         string
	RecordType   string
	MatchedValue string
}

// DNSPointersPerResource bounds the records read per resource; a resource
// with more is marked DNSTruncated.
const DNSPointersPerResource = 20

// dnsTargetTypes are the idle types a dns_points_to edge can resolve to
// (correlate.dnsPointsToTargetTypes). No DNS record can point at the others.
var dnsTargetTypes = map[string]bool{"elastic_ip": true, "load_balancer": true, "ec2_instance": true}

// Why an idle resource's DNS link is unknown.
const (
	DNSUnknownNoRecords  = "no DNS record inventory was seen in the last 48 hours"
	DNSUnknownNoSweep    = "no current correlation sweep stands behind the DNS links"
	DNSUnknownNewAsset   = "the resource was first seen after the last correlation sweep"
	DNSUnknownReadFailed = "the DNS link read failed"
)

// linkIdleDNS attaches to each resource the DNS records that resolve to it.
// The link is known only when DNS records are being collected, a current
// correlation sweep covers the resource, and the edge and record reads
// succeed; otherwise it is unknown with the reason, never an empty list.
func (s *Service) linkIdleDNS(ctx context.Context, r idleRepo, res []IdleResource, assets map[string]Asset) {
	var targets []*IdleResource
	for i := range res {
		if dnsTargetTypes[res[i].Type] {
			targets = append(targets, &res[i])
		} else {
			res[i].DNSKnown = true
		}
	}
	if len(targets) == 0 {
		return
	}
	unknown := func(why string, of []*IdleResource) {
		for _, t := range of {
			t.DNSKnown, t.DNSUnknownWhy = false, why
		}
	}
	hw, err := s.repo.TypeHighWater(ctx, "dns_record")
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("idle DNS link: dns_record high-water read failed; links unknown")
		unknown(DNSUnknownReadFailed, targets)
		return
	}
	if hw.IsZero() || s.now().Sub(hw) > IdleFreshness {
		unknown(DNSUnknownNoRecords, targets)
		return
	}
	sweep, err := s.latestSweepCached(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("idle DNS link: correlation sweep marker unreadable; links unknown")
		unknown(DNSUnknownNoSweep, targets)
		return
	}
	if !SweepFresh(sweep, s.now()) {
		unknown(DNSUnknownNoSweep, targets)
		return
	}
	var covered []*IdleResource
	for _, t := range targets {
		a, ok := assets[t.ID]
		if !ok || FirstSeenAfterView(a, sweep.ViewVersion) {
			unknown(DNSUnknownNewAsset, []*IdleResource{t})
			continue
		}
		covered = append(covered, t)
	}
	if len(covered) == 0 {
		return
	}
	ids := make([]string, len(covered))
	for i, t := range covered {
		ids[i] = t.ID
	}
	edges, err := r.DNSPointersTo(ctx, ids, DNSPointersPerResource+1)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("idle DNS link: dns_points_to read failed; links unknown")
		unknown(DNSUnknownReadFailed, covered)
		return
	}
	var recordIDs []string
	for _, e := range edges {
		recordIDs = append(recordIDs, e.SrcID)
	}
	slices.Sort(recordIDs)
	records := map[string]Asset{}
	if len(recordIDs) > 0 {
		rows, err := s.ByIDs(ctx, slices.Compact(recordIDs))
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("idle DNS link: record read failed; links unknown")
			unknown(DNSUnknownReadFailed, covered)
			return
		}
		for _, a := range rows {
			records[a.ID] = a
		}
	}
	byDst := map[string][]DNSPointer{}
	for _, e := range edges {
		rec := records[e.SrcID]
		byDst[e.DstID] = append(byDst[e.DstID], DNSPointer{
			RecordID: e.SrcID, Name: rec.Name, RecordType: rec.Metadata["type"],
			MatchedValue: e.Properties["matched_value"],
		})
	}
	for _, t := range covered {
		ptrs := byDst[t.ID]
		slices.SortFunc(ptrs, func(a, b DNSPointer) int { return strings.Compare(a.RecordID, b.RecordID) })
		if len(ptrs) > DNSPointersPerResource {
			ptrs, t.DNSTruncated = ptrs[:DNSPointersPerResource], true
		}
		t.DNS, t.DNSKnown = ptrs, true
	}
}
