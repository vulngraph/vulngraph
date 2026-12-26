package asset

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Idle reasons: what the inventory shows about a resource that bills while it
// does nothing. Each is a fact the collector read from the provider, never an
// inference from missing data.
const (
	// IdleUnattachedVolume is an EBS volume in state "available": attached to
	// no instance, still billed for every provisioned GB.
	IdleUnattachedVolume = "unattached_volume"
	// IdleUnassociatedIP is an Elastic IP associated with no instance or
	// network interface, still billed as a public IPv4 address.
	IdleUnassociatedIP = "unassociated_ip"
	// IdleOrphanedSnapshot is a completed EBS snapshot older than
	// SnapshotOrphanAge whose source volume is not in the inventory, in an
	// account and region whose volumes were read. A snapshot that backs an
	// AMI, or that AWS Backup or Data Lifecycle Manager manages, is not
	// orphaned; one whose AMI listing was not read, or whose source volume id
	// is empty or vol-ffffffff (a copy), is unassessed.
	IdleOrphanedSnapshot = "orphaned_snapshot"
	// IdleUnusedImage is an available AMI the account owns that no instance
	// in the inventory runs, in an account and region whose instances were read.
	IdleUnusedImage = "unused_ami"
	// IdleLoadBalancer is an active application or network load balancer
	// with no listener, or whose listeners forward only to target groups with
	// no registered target, and no listener answers itself (a fixed response
	// or a redirect to another host). Every listener and every group's
	// registrations were read; a balancer with any of them unread is not
	// listed.
	IdleLoadBalancer = "idle_load_balancer"
	// IdleStoppedInstance is an EC2 instance stopped for longer than
	// StoppedInstanceAge by its reported stop time, outside any Auto Scaling
	// group, still billed for its EBS volumes. One with no parseable stop
	// time is unassessed.
	IdleStoppedInstance = "stopped_instance"
)

// IdleTypes are the asset types the idle read covers. lb_target_group and
// ec2_instance are also read to decide other types' idleness (a balancer's
// targets, an AMI's users), so with either unread those verdicts are unknown.
var IdleTypes = []string{"ebs_volume", "elastic_ip", "ebs_snapshot", "ami", "ec2_instance", "load_balancer", "lb_target_group"}

// IdleCandidateLimit bounds one idle read. A larger set is reported as
// truncated, so a caller says "at least", never a complete total.
const IdleCandidateLimit = 500

// IdleFreshness is how recently a resource must have been seen to be listed.
// One seen earlier may already be gone: it is counted as stale, not listed.
const IdleFreshness = 48 * time.Hour

// SnapshotOrphanAge is how old a snapshot of a deleted volume must be to be
// listed: a younger one is often a deliberate final backup still in use.
const SnapshotOrphanAge = 90 * 24 * time.Hour

// StoppedInstanceAge is how long an instance must have been stopped to be
// listed, so an instance stopped overnight or for a short pause is not.
const StoppedInstanceAge = 30 * 24 * time.Hour

// IdleResource is one resource the inventory shows as idle, with the facts
// it is priced from and who it belongs to.
type IdleResource struct {
	ID        string
	Name      string
	Type      string
	Region    string
	AccountID string
	Reason    string
	// SizeGB is a volume's provisioned size (an orphaned snapshot's source
	// volume size; a stopped instance's root volume size); SizeKnown is false
	// when the collector did not report one.
	SizeGB    int
	SizeKnown bool
	// VolumeType is the EBS type (gp3, gp2, io1, ...); empty when the row was
	// collected before the type was recorded.
	VolumeType string
	// CreatedAt is a snapshot's start time; zero when not collected.
	CreatedAt time.Time
	// RefID is the resource the reason is about: an orphaned snapshot's
	// source volume, a stopped instance's root volume (empty when its root
	// device is not EBS).
	RefID string
	// RefFound is true when a stopped instance's root volume was seen within
	// IdleFreshness, so SizeGB and VolumeType are that volume's.
	RefFound bool
	// StoppedAt is a stopped instance's stop time; zero when EC2 gave none.
	StoppedAt time.Time
	// LBType is an idle balancer's type (application, network) and
	// TargetGroups the number of target groups its listeners forward to: 0
	// means it has no listener at all.
	LBType       string
	TargetGroups int
	LastSeen     time.Time
	Owner        Ownership
	OwnerKnown   bool
	Environment  EnvClassification
	// DNS lists the DNS records that resolve to the resource (correlated
	// dns_points_to edges), at most DNSPointersPerResource; DNSTruncated is
	// true when more exist. DNSKnown is false, with DNSUnknownWhy, when the
	// link could not be read: an unknown link is never "no records". A type
	// no DNS record can resolve to is known, with none.
	DNS           []DNSPointer
	DNSKnown      bool
	DNSTruncated  bool
	DNSUnknownWhy string
}

// IdleReport is the idle set seen within IdleFreshness. Truncated means more
// matched than IdleCandidateLimit. Stale counts the resources of an idle
// shape, by their own facts, last seen earlier. Unassessed counts the
// resources whose idleness could not be decided because a fact it depends on
// was not read (the volumes or instances of their account and region, a
// balancer's listeners or target registrations). Unread names the idle types
// with no row seen within IdleFreshness: their inventory is not being
// collected, so their waste is unknown, not zero.
type IdleReport struct {
	Resources  []IdleResource
	Truncated  bool
	Stale      int
	Unassessed int
	Unread     []string
}

type idleRepo interface {
	IdleCandidates(ctx context.Context, fresh time.Duration, limit int) ([]IdleResource, error)
	IdleSnapshots(ctx context.Context, fresh, minAge time.Duration, limit int) ([]IdleResource, error)
	IdleImages(ctx context.Context, fresh time.Duration, limit int) ([]IdleResource, error)
	IdleLoadBalancers(ctx context.Context, fresh time.Duration, limit int) ([]IdleResource, error)
	IdleStoppedInstances(ctx context.Context, fresh, minAge time.Duration, limit int) ([]IdleResource, error)
	IdleStale(ctx context.Context, fresh, snapshotAge, stoppedAge time.Duration) (int, error)
	IdleUnassessed(ctx context.Context, fresh, snapshotAge time.Duration) (int, error)
	DNSPointersTo(ctx context.Context, dstIDs []string, perTarget int) ([]Edge, error)
}

// ErrIdleUnsupported is returned when the wired repository cannot read the
// idle set. It is an error, not an empty report: no rows would read as "no
// waste".
var ErrIdleUnsupported = errors.New("asset: idle resources require the ClickHouse repository")

// IdleResources returns live inventory that bills while idle, with each
// resource's name, owner, environment and the DNS records that resolve to
// it. An owner read that fails is an error; an owner no tier names is
// OwnerKnown with Owner.Unowned(). A DNS link read that fails leaves the
// resources' links unknown (DNSKnown false), not the report failed.
func (s *Service) IdleResources(ctx context.Context) (IdleReport, error) {
	r, ok := s.repo.(idleRepo)
	if !ok {
		return IdleReport{}, ErrIdleUnsupported
	}
	var report IdleReport
	for _, t := range IdleTypes {
		hw, err := s.repo.TypeHighWater(ctx, t)
		if err != nil {
			return IdleReport{}, fmt.Errorf("IdleResources: %w", err)
		}
		if hw.IsZero() || s.now().Sub(hw) > IdleFreshness {
			report.Unread = append(report.Unread, t)
		}
	}
	// One bounded read per shape, each one past the limit, so any shape
	// alone can prove truncation.
	n := IdleCandidateLimit + 1
	reads := []func() ([]IdleResource, error){
		func() ([]IdleResource, error) { return r.IdleCandidates(ctx, IdleFreshness, n) },
		func() ([]IdleResource, error) { return r.IdleSnapshots(ctx, IdleFreshness, SnapshotOrphanAge, n) },
		func() ([]IdleResource, error) { return r.IdleImages(ctx, IdleFreshness, n) },
		func() ([]IdleResource, error) { return r.IdleLoadBalancers(ctx, IdleFreshness, n) },
		func() ([]IdleResource, error) {
			return r.IdleStoppedInstances(ctx, IdleFreshness, StoppedInstanceAge, n)
		},
	}
	lists := make([][]IdleResource, 0, len(reads))
	for _, read := range reads {
		found, err := read()
		if err != nil {
			return IdleReport{}, fmt.Errorf("IdleResources: %w", err)
		}
		lists = append(lists, found)
	}
	report.Resources, report.Truncated = mergeIdle(lists, IdleCandidateLimit)
	var err error
	report.Stale, err = r.IdleStale(ctx, IdleFreshness, SnapshotOrphanAge, StoppedInstanceAge)
	if err != nil {
		return IdleReport{}, fmt.Errorf("IdleResources: %w", err)
	}
	report.Unassessed, err = r.IdleUnassessed(ctx, IdleFreshness, SnapshotOrphanAge)
	if err != nil {
		return IdleReport{}, fmt.Errorf("IdleResources: %w", err)
	}
	if len(report.Resources) == 0 {
		return report, nil
	}

	ids := make([]string, len(report.Resources))
	for i, res := range report.Resources {
		ids[i] = res.ID
	}
	assets, err := s.ByIDs(ctx, ids)
	if err != nil {
		return IdleReport{}, fmt.Errorf("IdleResources: %w", err)
	}
	owners, err := s.ResolveOwners(ctx, assets, nil)
	if err != nil {
		return IdleReport{}, fmt.Errorf("IdleResources: %w", err)
	}
	byID := make(map[string]Asset, len(assets))
	for _, a := range assets {
		byID[a.ID] = a
	}
	for i := range report.Resources {
		res := &report.Resources[i]
		a, ok := byID[res.ID]
		if !ok {
			continue
		}
		res.Name = a.Name
		res.Environment = ClassifyEnvironment(a)
		if o, ok := owners[a.ID]; ok && o.Resolved() {
			res.Owner, res.OwnerKnown = o, true
		}
	}
	s.linkIdleDNS(ctx, r, report.Resources, byID)
	return report, nil
}

// mergeIdle interleaves the per-shape lists, each already largest first,
// taking one item from each in turn up to limit, so one large shape cannot
// crowd every other out of the read. truncated is true when the lists hold
// more than limit items between them.
func mergeIdle(lists [][]IdleResource, limit int) ([]IdleResource, bool) {
	total := 0
	for _, l := range lists {
		total += len(l)
	}
	out := make([]IdleResource, 0, min(total, limit))
	for i := 0; len(out) < limit && len(out) < total; i++ {
		for _, l := range lists {
			if i < len(l) && len(out) < limit {
				out = append(out, l[i])
			}
		}
	}
	return out, total > limit
}
