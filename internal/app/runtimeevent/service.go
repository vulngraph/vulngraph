package runtimeevent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Store keeps the stored samples.
type Store interface {
	Insert(ctx context.Context, rows []Row) error
}

// Assets is the slice of the asset service a delivery needs. Both reads are by
// exact id.
type Assets interface {
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
	LiveIDs(ctx context.Context, ids []string) ([]string, error)
}

// Auditor writes the audit row for a refused delivery. *audit.Service
// implements it.
type Auditor interface {
	Record(ctx context.Context, action, targetType, targetID string, details map[string]any)
}

// Limiter is a per-key token bucket. *auth.KeyedLimiter implements it.
type Limiter interface {
	AllowN(key string, n int) (bool, time.Duration)
}

// RateLimitError is a key over its request or event budget. It matches
// ErrRateLimited.
type RateLimitError struct{ RetryAfter time.Duration }

func (e *RateLimitError) Error() string        { return ErrRateLimited.Error() }
func (e *RateLimitError) Is(target error) bool { return target == ErrRateLimited }

// RetryAfterSeconds is the Retry-After value: whole seconds, at least one.
func (e *RateLimitError) RetryAfterSeconds() int {
	return max(1, int(math.Ceil(e.RetryAfter.Seconds())))
}

// clusterName is the shape a cluster name must have to be looked up. It has no
// "/", so "<cluster>/cluster" can name only the cluster asset of that cluster.
var clusterName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@+=,-]{0,252}$`)

// Refusal audit budget: per (caller, reason), one row a minute after a burst of
// three. A suppressed refusal is logged, not audited.
const (
	refusalAuditPerMinute = 1
	refusalAuditBurst     = 3
)

// Service validates, attaches and stores deliveries.
type Service struct {
	store    Store
	assets   Assets
	audit    Auditor
	requests Limiter // charged one per request, before the body is read
	events   Limiter // charged one per stored event
	refusals Limiter // bounds the audit rows refusals write
	now      func() time.Time
}

// NewService builds the service. requests and events are separate budgets: a
// forwarder that sends one event per request is bounded by the first, one that
// batches by the second.
func NewService(store Store, assets Assets, audit Auditor, requests, events Limiter) *Service {
	return &Service{
		store: store, assets: assets, audit: audit, requests: requests, events: events,
		refusals: auth.NewKeyedLimiter(refusalAuditPerMinute, refusalAuditBurst), now: time.Now,
	}
}

// Deliver decodes the body, attaches each event to an asset and stores them in
// one batch. A refusal is audited, at most a few rows a minute per caller and
// reason; an accepted delivery is logged once with its counts. The body is not
// read for a caller that may not deliver or that is over its request budget.
func (s *Service) Deliver(ctx context.Context, p Principal, cluster string, body io.Reader) (Counts, error) {
	counts, events, err := s.deliver(ctx, p, cluster, body)
	if err != nil {
		s.recordRefusal(ctx, p, cluster, events, err)
		return Counts{}, err
	}
	log.FromContext(ctx).Info().Str("cluster", cluster).Str("runtime_events_key_id", p.KeyID).
		Int("accepted", counts.Accepted).Int("matched", counts.Matched).
		Int("unmatched", counts.Unmatched).Int("ignored", counts.Ignored).
		Msg("runtime events accepted")
	return counts, nil
}

func (s *Service) deliver(ctx context.Context, p Principal, cluster string, body io.Reader) (Counts, int, error) {
	if !p.MaySubmit() {
		return Counts{}, 0, ErrForbidden
	}
	if ok, wait := s.requests.AllowN(p.KeyID, 1); !ok {
		return Counts{}, 0, &RateLimitError{RetryAfter: wait}
	}
	now := s.now()
	batch, err := Decode(body, cluster, now)
	if err != nil {
		return Counts{}, 0, err
	}
	total := len(batch.Events) + batch.Ignored
	if len(batch.Events) > 0 {
		if ok, wait := s.events.AllowN(p.KeyID, len(batch.Events)); !ok {
			return Counts{}, total, &RateLimitError{RetryAfter: wait}
		}
	}
	clusterID, err := s.liveCluster(ctx, cluster)
	if err != nil {
		return Counts{}, total, err
	}
	targets, err := s.attach(ctx, cluster, clusterID, batch.Events)
	if err != nil {
		return Counts{}, total, fmt.Errorf("Deliver: %w", err)
	}
	counts := Counts{Accepted: total, Ignored: batch.Ignored}
	rows := make([]Row, len(batch.Events))
	for i, ev := range batch.Events {
		rows[i] = Row{AssetID: targets[i], Event: ev, IngestedAt: now.UTC()}
		if targets[i] == "" {
			counts.Unmatched++
		} else {
			counts.Matched++
		}
	}
	if err := s.store.Insert(ctx, rows); err != nil {
		return Counts{}, total, fmt.Errorf("Deliver: %w", err)
	}
	return counts, total, nil
}

func (s *Service) liveCluster(ctx context.Context, cluster string) (string, error) {
	if !clusterName.MatchString(cluster) {
		return "", ErrClusterNotFound
	}
	id := cluster + "/cluster"
	live, err := s.assets.LiveIDs(ctx, []string{id})
	if err != nil {
		return "", fmt.Errorf("liveCluster: %w", err)
	}
	if !slices.Contains(live, id) {
		return "", ErrClusterNotFound
	}
	return id, nil
}

// attach returns, per event, the id of the asset it is about, or "" when none
// is found. It never guesses: only exact ids that exist and are live are used.
func (s *Service) attach(ctx context.Context, cluster, clusterID string, events []Event) ([]string, error) {
	podIDs := make([]string, 0, len(events))
	for _, ev := range events {
		if id, ok := podID(cluster, ev); ok {
			podIDs = append(podIDs, id)
		}
	}
	slices.Sort(podIDs)
	podIDs = slices.Compact(podIDs)
	pods := map[string]asset.Asset{}
	if len(podIDs) > 0 {
		found, err := s.assets.ByIDs(ctx, podIDs)
		if err != nil {
			return nil, fmt.Errorf("attach: %w", err)
		}
		for _, a := range found {
			if a.Type == "k8s_pod" {
				pods[a.ID] = a
			}
		}
	}

	candidates := slices.Clone(podIDs)
	owners := make([]string, len(events))
	for i, ev := range events {
		owners[i] = ownerID(cluster, ev, pods)
		if owners[i] != "" {
			candidates = append(candidates, owners[i])
		}
	}
	live := map[string]bool{}
	if len(candidates) > 0 {
		ids, err := s.assets.LiveIDs(ctx, candidates)
		if err != nil {
			return nil, fmt.Errorf("attach: %w", err)
		}
		for _, id := range ids {
			live[id] = true
		}
	}

	targets := make([]string, len(events))
	for i, ev := range events {
		pid, hasPod := podID(cluster, ev)
		switch {
		case hasPod && live[owners[i]]:
			targets[i] = owners[i]
		case hasPod && live[pid] && pods[pid].ID != "":
			targets[i] = pid
		case !hasPod && ev.Namespace == "" && ev.Pod == "":
			targets[i] = clusterID
		}
	}
	return targets, nil
}

// podID is the pod asset id an event names. It needs both namespace and pod.
func podID(cluster string, ev Event) (string, bool) {
	if ev.Namespace == "" || ev.Pod == "" {
		return "", false
	}
	return fmt.Sprintf("%s/pod/%s/%s", cluster, ev.Namespace, ev.Pod), true
}

// ownerID is the id of the workload that owns the event's pod: from the pod
// asset's own owner metadata when the pod is known, else, for Tetragon, from
// the workload the sensor names. The caller still checks the asset is live.
func ownerID(cluster string, ev Event, pods map[string]asset.Asset) string {
	pid, ok := podID(cluster, ev)
	if !ok {
		return ""
	}
	if pod, found := pods[pid]; found {
		id, _ := checks.WorkloadOwnerID(pod)
		return id
	}
	if ev.Source != SourceTetragon || ev.Workload == "" {
		return ""
	}
	owner := asset.Asset{
		Type: "k8s_pod", Region: cluster,
		Metadata: map[string]string{"owner_kind": ev.WorkloadKind, "owner_name": ev.Workload, "namespace": ev.Namespace},
	}
	id, _ := checks.WorkloadOwnerID(owner)
	return id
}

func (s *Service) recordRefusal(ctx context.Context, p Principal, cluster string, events int, err error) {
	reason := refusalReason(err)
	if ok, _ := s.refusals.AllowN(p.caller()+"\x00"+reason, 1); !ok {
		log.FromContext(ctx).Warn().Str("reason", reason).Str("caller", p.caller()).
			Msg("runtime events refusal not audited: audit budget for this caller and reason is spent")
		return
	}
	target := cluster
	if !clusterName.MatchString(target) {
		target = "unknown"
	}
	d := map[string]any{"reason": reason, "events": events}
	if p.KeyID != "" {
		d["runtime_events_key_id"] = p.KeyID
	}
	s.audit.Record(ctx, AuditActionRefused, AuditTargetCluster, target, d)
}

// refusalReason is the stable code audited for a refusal; it never carries
// submitted text.
func refusalReason(err error) string {
	switch {
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	case errors.Is(err, ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, ErrClusterNotFound):
		return "cluster_not_found"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	case errors.Is(err, ErrTooLarge):
		return "too_large"
	default:
		return "error"
	}
}
