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
)

// IdleTypes are the asset types the idle read covers.
var IdleTypes = []string{"ebs_volume", "elastic_ip"}

// IdleCandidateLimit bounds one idle read. A larger set is reported as
// truncated, so a caller says "at least", never a complete total.
const IdleCandidateLimit = 500

// IdleFreshness is how recently a resource must have been seen to be listed.
// One seen earlier may already be gone: it is counted as stale, not listed.
const IdleFreshness = 48 * time.Hour

// IdleResource is one resource the inventory shows as idle, with the facts
// it is priced from and who it belongs to.
type IdleResource struct {
	ID        string
	Name      string
	Type      string
	Region    string
	AccountID string
	Reason    string
	// SizeGB is a volume's provisioned size; SizeKnown is false when the
	// collector did not report one.
	SizeGB    int
	SizeKnown bool
	// VolumeType is the EBS type (gp3, gp2, io1, ...); empty when the row was
	// collected before the type was recorded.
	VolumeType  string
	LastSeen    time.Time
	Owner       Ownership
	OwnerKnown  bool
	Environment EnvClassification
}

// IdleReport is the idle set seen within IdleFreshness, largest volumes
// first. Truncated means more matched than IdleCandidateLimit. Stale counts
// the idle resources last seen earlier. Unread names the idle types with no
// row seen within IdleFreshness: their inventory is not being collected, so
// their waste is unknown, not zero.
type IdleReport struct {
	Resources []IdleResource
	Truncated bool
	Stale     int
	Unread    []string
}

type idleRepo interface {
	IdleCandidates(ctx context.Context, fresh time.Duration, limit int) ([]IdleResource, error)
	IdleStale(ctx context.Context, fresh time.Duration) (int, error)
}

// ErrIdleUnsupported is returned when the wired repository cannot read the
// idle set. It is an error, not an empty report: no rows would read as "no
// waste".
var ErrIdleUnsupported = errors.New("asset: idle resources require the ClickHouse repository")

// IdleResources returns live inventory that bills while idle, with each
// resource's name, owner and environment. An owner read that fails is an
// error; an owner no tier names is OwnerKnown with Owner.Unowned().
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
	found, err := r.IdleCandidates(ctx, IdleFreshness, IdleCandidateLimit+1)
	if err != nil {
		return IdleReport{}, fmt.Errorf("IdleResources: %w", err)
	}
	report.Stale, err = r.IdleStale(ctx, IdleFreshness)
	if err != nil {
		return IdleReport{}, fmt.Errorf("IdleResources: %w", err)
	}
	report.Resources = found
	if len(found) > IdleCandidateLimit {
		report.Resources, report.Truncated = found[:IdleCandidateLimit], true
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
	return report, nil
}
