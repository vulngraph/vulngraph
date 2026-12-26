package costdata

import (
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// snapshotGBMonthUSD is the us-east-1 EBS snapshot standard-tier price per
// GB-month of data stored. A snapshot stores only the blocks that changed
// since the previous one, and those bytes are not collected, so size times
// this price is a ceiling, never an estimate.
const snapshotGBMonthUSD = 0.05

// lbHourlyUSD is the us-east-1 hourly base charge of a load balancer by type.
// Capacity units (LCU, NLCU) are billed on top, so a price from it is a floor.
var lbHourlyUSD = map[string]float64{
	"application": 0.0225,
	"network":     0.0225,
}

// priceVolume prices EBS storage: size times the type's GB-month price.
func priceVolume(o *Opportunity, r asset.IdleResource) {
	price, typeKnown := ebsGBMonthUSD[r.VolumeType]
	switch {
	case !r.SizeKnown:
		o.NotPricedReason = "the volume size was not collected"
	case r.VolumeType == "":
		o.NotPricedReason = "the volume type was not collected yet (it is read from the next sync)"
	case !typeKnown:
		o.NotPricedReason = "no list price is known for volume type " + r.VolumeType
	default:
		o.Priced = true
		o.MonthlyUSD = float64(r.SizeGB) * price
		o.PriceBasis = fmt.Sprintf("%d GB x $%.3f per GB-month (%s storage)", r.SizeGB, price, r.VolumeType)
		if r.VolumeType == "io1" || r.VolumeType == "io2" || r.VolumeType == "gp3" {
			o.PriceBasis += "; provisioned IOPS and throughput are extra, so this is a floor"
		}
	}
}

// priceSnapshot lists an orphaned snapshot unpriced: its billed bytes are not
// collected, and its source volume's size is only a ceiling.
func priceSnapshot(o *Opportunity, r asset.IdleResource) {
	o.Action = "Confirm no restore, AMI or backup plan needs it, then delete it or move it to the archive tier. An AMI registered from it must be deregistered first."
	o.Evidence = "EBS snapshot"
	if !r.CreatedAt.IsZero() {
		o.Evidence += " started " + r.CreatedAt.UTC().Format(time.DateOnly)
	}
	o.Evidence += fmt.Sprintf(" (over %d days ago); its source volume %s is not in the inventory", int(asset.SnapshotOrphanAge.Hours()/24), r.RefID)
	o.NotPricedReason = "a snapshot bills the changed blocks it stores, which are not collected"
	if r.SizeKnown {
		o.Evidence += fmt.Sprintf(", source volume %d GB", r.SizeGB)
		o.NotPricedReason += fmt.Sprintf("; %d GB x $%.2f per GB-month = $%.2f is a ceiling, not an estimate",
			r.SizeGB, snapshotGBMonthUSD, float64(r.SizeGB)*snapshotGBMonthUSD)
	}
}

// priceBalancer prices an idle balancer's hourly base charge, a floor.
func priceBalancer(o *Opportunity, r asset.IdleResource) {
	o.Action = "Delete it if nothing should be served (delete or repoint the DNS records that name it first); otherwise register targets."
	if r.TargetGroups == 0 {
		o.Evidence = fmt.Sprintf("%s load balancer is active with no listener", r.LBType)
	} else {
		o.Evidence = fmt.Sprintf("%s load balancer is active; the %d target %s its listeners forward to %s no registered target",
			r.LBType, r.TargetGroups, plural(r.TargetGroups, "group", "groups"), plural(r.TargetGroups, "has", "have"))
	}
	price, ok := lbHourlyUSD[r.LBType]
	if !ok {
		o.NotPricedReason = "no list price is known for load balancer type " + r.LBType
		return
	}
	o.Priced = true
	o.MonthlyUSD = price * hoursPerMonth
	o.PriceBasis = fmt.Sprintf("$%.4f per hour x %d hours (%s load balancer base charge); capacity units are extra, so this is a floor",
		price, hoursPerMonth, r.LBType)
}

// priceStoppedInstance prices a stopped instance's root volume storage, a
// floor: the data volumes attached to it are not collected.
func priceStoppedInstance(o *Opportunity, r asset.IdleResource) {
	o.Action = "Ask the owner first: a stopped instance may be a deliberate standby. If it is no longer needed, snapshot what matters and terminate it; otherwise start it, or delete the volumes it does not need."
	o.Evidence = "EC2 instance stopped since " + r.StoppedAt.UTC().Format(time.DateOnly) +
		" (it may be a deliberate standby, such as a disaster-recovery or cold spare)"
	switch {
	case r.RefID == "":
		o.NotPricedReason = "its root device is not an EBS volume (or was not recorded), and the data volumes attached to it are not collected"
		return
	case !r.RefFound:
		o.NotPricedReason = "its root volume " + r.RefID + " was not seen in the inventory in the last 48 hours"
		return
	}
	o.Evidence += "; root volume " + r.RefID
	if r.SizeKnown {
		o.Evidence += fmt.Sprintf(", %d GB", r.SizeGB)
	}
	if r.VolumeType != "" {
		o.Evidence += " " + r.VolumeType
	}
	priceVolume(o, r)
	if o.Priced {
		o.PriceBasis = "root volume " + o.PriceBasis + "; data volumes attached to the instance are not collected, so this is a floor"
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
