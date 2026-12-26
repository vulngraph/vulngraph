package jobs

import (
	"context"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// dnsTargetStore reads the inventory resources that hold, or held, the values
// DNS records point at (asset.Service.DNSTargetHolders).
type dnsTargetStore interface {
	DNSTargetHolders(ctx context.Context, q asset.DNSTargetQuery) ([]asset.DNSTargetHolder, error)
}

// connectorLister lists the connectors whose stored rows can vouch for a
// resource (connector.Service.List).
type connectorLister interface {
	List(ctx context.Context, enabledOnly bool) ([]connector.Connector, error)
}

// dnsHolderAllowance is how far a live resource's last_seen may trail its
// connector's latest successful sync: the same allowance as
// compliance.SweepAllowance, pinned by TestRestampWriteIntervalFitsEveryStampReader.
const dnsHolderAllowance = connector.DefaultStaleAfter + asset.RestampWriteInterval

// stampDNSTakeoverTargets judges every DNS record of this sweep against the
// inventory, so the takeover checks can tell a live target from a gone one
// (checks.StampDNSTakeoverTargets). It runs before the fingerprint: a target
// that disappears changes the record's stamp, and so its check result.
//
// This sweep's own assets are current by construction. A stored resource of
// this connector the sweep did not return is gone when the sweep was complete
// and unknown when it was partial. Another connector's stored resource counts
// only when that connector can vouch for it: enabled, synced recently, and its
// latest sync complete. A resource in a region its connector does not read
// (excluded or unreachable) is unknown either way. Nothing read means unknown,
// never clean.
func stampDNSTakeoverTargets(ctx context.Context, store dnsTargetStore, conns connectorLister, c connector.Connector, assets []asset.Asset, partial bool, now time.Time) {
	connectorID := c.ID
	var q asset.DNSTargetQuery
	for _, a := range assets {
		for _, t := range checks.DNSRecordTargets(a) {
			switch t.Kind {
			case checks.TargetIP:
				q.IPs = append(q.IPs, t.Key)
			case checks.TargetBucket:
				q.Buckets = append(q.Buckets, t.Key)
			default:
				q.Domains = append(q.Domains, t.Key)
			}
		}
	}
	if q.Empty() {
		checks.StampDNSTakeoverTargets(assets, func(checks.DNSTarget) checks.Holding { return checks.HoldingUnseen })
		return
	}
	for _, l := range []*[]string{&q.IPs, &q.Domains, &q.Buckets} {
		slices.Sort(*l)
		*l = slices.Compact(*l)
	}
	logger := log.FromContext(ctx)
	holders, err := store.DNSTargetHolders(ctx, q)
	if err != nil {
		logger.Warn().Err(err).Str("connector_id", connectorID).Msg("sync: DNS target inventory unread — takeover checks leave inventory-joined records unknown")
		checks.StampDNSTakeoverTargets(assets, nil)
		return
	}
	known, err := conns.List(ctx, false)
	if err != nil {
		logger.Warn().Err(err).Str("connector_id", connectorID).Msg("sync: connectors unread — other connectors' DNS targets are unknown")
		known = nil
	}
	h := newDNSHoldings(c, assets, partial)
	h.addStored(holders, known, now)
	checks.StampDNSTakeoverTargets(assets, h.holding)
}

// dnsHoldings is what the inventory says about each target key.
type dnsHoldings struct {
	self    connector.Connector // the connector this sweep reads
	partial bool
	sweep   map[string]asset.Asset // this sweep's assets by id
	state   map[checks.DNSTarget]checks.Holding
}

func newDNSHoldings(self connector.Connector, sweep []asset.Asset, partial bool) *dnsHoldings {
	h := &dnsHoldings{self: self, partial: partial, sweep: map[string]asset.Asset{}, state: map[checks.DNSTarget]checks.Holding{}}
	for _, a := range sweep {
		h.sweep[a.ID] = a
		for _, t := range heldTargets(a.Type, a.ID, a.PublicIP, a.Domain) {
			h.state[t] = checks.HoldingLive
		}
	}
	return h
}

// addStored folds in the stored holders. A key keeps the strongest answer:
// live over unknown over gone.
func (h *dnsHoldings) addStored(holders []asset.DNSTargetHolder, conns []connector.Connector, now time.Time) {
	byID := make(map[string]connector.Connector, len(conns))
	for _, c := range conns {
		byID[c.ID] = c
	}
	for _, hd := range holders {
		// This sweep's own version of a resource is newer than any stored one.
		if a, seen := h.sweep[hd.ID]; seen && hd.ConnectorID == h.self.ID {
			hd.PublicIP, hd.Domain = a.PublicIP, a.Domain
		}
		holds := heldTargets(hd.Type, hd.ID, hd.PublicIP, hd.Domain)
		// A resource whose latest version holds a key holds it with its own
		// state. An address an older version held and the latest lacks was let
		// go: the resource was seen releasing it, whatever has become of it.
		state := h.storedState(hd, byID, now)
		for _, t := range holds {
			h.raise(t, state)
		}
		for _, t := range heldTargets(hd.Type, hd.ID, strings.Join(hd.PastPublicIPs, ","), "") {
			if t.Kind == checks.TargetIP && !slices.Contains(holds, t) {
				h.raise(t, checks.HoldingGone)
			}
		}
	}
}

// storedState is whether a stored resource still exists: live, gone, or
// unknown when nothing current can vouch either way.
func (h *dnsHoldings) storedState(hd asset.DNSTargetHolder, conns map[string]connector.Connector, now time.Time) checks.Holding {
	if hd.ConnectorID == h.self.ID {
		if _, seen := h.sweep[hd.ID]; seen {
			return checks.HoldingLive
		}
		if h.partial || unreadRegion(h.self, hd.Region) {
			return checks.HoldingUnknown
		}
		return checks.HoldingGone
	}
	c, ok := conns[hd.ConnectorID]
	if hd.ConnectorID == "" || !ok || !c.Enabled || c.LastSuccessAt == nil {
		return checks.HoldingUnknown
	}
	if !hd.LastSeen.Before(c.LastSuccessAt.Add(-dnsHolderAllowance)) {
		return checks.HoldingLive
	}
	if c.PartialStreak != 0 || c.Stale(now, connector.DefaultStaleAfter) || unreadRegion(c, hd.Region) {
		return checks.HoldingUnknown
	}
	return checks.HoldingGone
}

// unreadRegion reports whether c's syncs leave region out.
func unreadRegion(c connector.Connector, region string) bool {
	return slices.Contains(c.ExcludedRegions, region) || slices.Contains(c.UnreachableRegions, region)
}

// raise records state for t unless t already has a stronger answer.
func (h *dnsHoldings) raise(t checks.DNSTarget, state checks.Holding) {
	rank := func(s checks.Holding) int {
		switch s {
		case checks.HoldingLive:
			return 3
		case checks.HoldingUnknown:
			return 2
		case checks.HoldingGone:
			return 1
		}
		return 0
	}
	if rank(state) > rank(h.state[t]) {
		h.state[t] = state
	}
}

func (h *dnsHoldings) holding(t checks.DNSTarget) checks.Holding {
	return h.state[t]
}

// heldTargets are the target keys a resource's current fields hold. A DNS
// record's own public IP is the value it points at, not one it holds.
func heldTargets(typ, id, publicIP, domain string) []checks.DNSTarget {
	var out []checks.DNSTarget
	switch {
	case typ == asset.DNSTargetBucketType:
		out = append(out, checks.DNSTarget{Kind: checks.TargetBucket, Key: id})
	case slices.Contains(asset.DNSTargetDomainTypes, typ) && domain != "":
		kind := checks.TargetLoadBalancer
		if typ == "cloudfront_distribution" {
			kind = checks.TargetCloudFront
		}
		out = append(out, checks.DNSTarget{Kind: kind, Key: strings.ToLower(strings.TrimSuffix(domain, "."))})
	case slices.Contains(asset.DNSTargetIPTypes, typ):
		for _, v := range strings.Split(publicIP, ",") {
			if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil {
				out = append(out, checks.DNSTarget{Kind: checks.TargetIP, Key: ip.String()})
			}
		}
	}
	return out
}
