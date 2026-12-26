package costdata

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// IdleSource is the inventory read savings opportunities are built from.
// *asset.Service implements it.
type IdleSource interface {
	IdleResources(ctx context.Context) (asset.IdleReport, error)
}

// WithIdleSource wires the inventory read behind Opportunities. Without it,
// Opportunities returns ErrOpportunitiesUnavailable.
func (s *Service) WithIdleSource(src IdleSource) *Service { s.idle = src; return s }

// PricingBasis names where every opportunity price comes from. Prices are
// on-demand list prices, not the account's bill: discounts, credits and
// other regions' rates are not applied.
const PricingBasis = "AWS on-demand list prices for us-east-1 (USD); other regions, discounts and credits are not applied"

// hoursPerMonth is AWS's own monthly conversion for hourly prices.
const hoursPerMonth = 730

// publicIPv4HourlyUSD is the AWS charge for an idle Elastic IP, the same in
// every commercial region.
const publicIPv4HourlyUSD = 0.005

// ebsGBMonthUSD is the us-east-1 storage price per provisioned GB-month by
// volume type. io1/io2 provisioned IOPS and gp3 throughput above the baseline
// are billed on top and are not included.
var ebsGBMonthUSD = map[string]float64{
	"gp3":      0.08,
	"gp2":      0.10,
	"io1":      0.125,
	"io2":      0.125,
	"st1":      0.045,
	"sc1":      0.015,
	"standard": 0.05,
}

// Opportunities returns the current idle inventory priced as monthly
// savings, largest first, then the unpriced ones. Every idle reason is
// hygiene: the inventory shows the resource is used by nothing.
func (s *Service) Opportunities(ctx context.Context) (OpportunityReport, error) {
	if s.idle == nil {
		return OpportunityReport{}, ErrOpportunitiesUnavailable
	}
	idle, err := s.idle.IdleResources(ctx)
	if err != nil {
		return OpportunityReport{}, fmt.Errorf("Opportunities: %w", err)
	}
	rep := priceOpportunities(idle)
	s.linkTakeoverFindings(ctx, &rep)
	return rep, nil
}

func priceOpportunities(idle asset.IdleReport) OpportunityReport {
	out := OpportunityReport{
		Truncated:    idle.Truncated,
		Stale:        idle.Stale,
		Unassessed:   idle.Unassessed,
		Unread:       idle.Unread,
		PricingBasis: PricingBasis,
	}
	for _, r := range idle.Resources {
		o := priceOne(r)
		if o.Priced {
			out.Priced++
			out.MonthlyUSD += o.MonthlyUSD
		} else {
			out.NotPriced++
		}
		out.Items = append(out.Items, o)
	}
	// No figure at all when every idle type went uncollected, or idle
	// resources exist and none could be priced: $0 would read as "no waste".
	out.MonthlyKnown = len(idle.Unread) < len(asset.IdleTypes) && (out.Priced > 0 || out.NotPriced == 0)
	out.MonthlyIsFloor = out.NotPriced > 0 || out.Stale > 0 || out.Unassessed > 0 || out.Truncated || len(idle.Unread) > 0
	rank := func(o Opportunity) int {
		if o.Priced {
			return 0
		}
		return 1
	}
	slices.SortFunc(out.Items, func(a, b Opportunity) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(b.MonthlyUSD, a.MonthlyUSD), strings.Compare(a.AssetID, b.AssetID))
	})
	return out
}

func priceOne(r asset.IdleResource) Opportunity {
	o := Opportunity{
		AssetID:     r.ID,
		Name:        r.Name,
		Type:        r.Type,
		Region:      r.Region,
		AccountID:   r.AccountID,
		Reason:      r.Reason,
		Category:    CategoryHygiene,
		OwnerKnown:  r.OwnerKnown,
		Owner:       r.Owner.Team,
		Environment: string(r.Environment.Env),
		LastSeen:    r.LastSeen,
	}
	if o.Environment == "" {
		o.Environment = string(asset.EnvUnknown)
	}
	o.DNSKnown, o.DNSUnknownReason, o.DNSRecordsTruncated = r.DNSKnown, r.DNSUnknownWhy, r.DNSTruncated
	for _, p := range r.DNS {
		o.DNSRecords = append(o.DNSRecords, DNSRecordLink{RecordID: p.RecordID, Name: p.Name, RecordType: p.RecordType, MatchedValue: p.MatchedValue})
	}
	switch r.Reason {
	case asset.IdleUnattachedVolume:
		o.Action = "Attach it if it is still needed; otherwise snapshot it if the data matters, then delete the volume."
		o.Evidence = "EBS volume state is available (attached to no instance)"
		if r.SizeKnown {
			o.Evidence += fmt.Sprintf(", %d GB", r.SizeGB)
		}
		if r.VolumeType != "" {
			o.Evidence += " " + r.VolumeType
		}
		priceVolume(&o, r)
	case asset.IdleUnassociatedIP:
		o.Action = "Release the Elastic IP if nothing depends on the address (check DNS records and allow-lists first)."
		o.Evidence = "Elastic IP has no association and no network interface"
		o.Priced = true
		o.MonthlyUSD = publicIPv4HourlyUSD * hoursPerMonth
		o.PriceBasis = fmt.Sprintf("$%.3f per hour x %d hours (public IPv4 address)", publicIPv4HourlyUSD, hoursPerMonth)
	case asset.IdleOrphanedSnapshot:
		priceSnapshot(&o, r)
	case asset.IdleUnusedImage:
		o.Action = "Check that no launch template, Auto Scaling group or account it is shared with launches it, then deregister it and delete its snapshots."
		o.Evidence = "AMI owned by the account, state available; no instance in the inventory runs it. Launch templates, Auto Scaling groups and accounts outside the inventory are not checked"
		o.NotPricedReason = "an AMI bills only for its backing snapshots, whose stored data is not collected"
	case asset.IdleLoadBalancer:
		priceBalancer(&o, r)
	case asset.IdleStoppedInstance:
		priceStoppedInstance(&o, r)
	default:
		o.NotPricedReason = "no price rule for this resource"
	}
	return o
}
