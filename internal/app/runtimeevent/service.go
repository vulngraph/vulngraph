package runtimeevent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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

// validClusterName reports whether s can name a cluster in a lookup: any
// connector can store the operator's own text, so the rule is only that it is
// printable UTF-8 of 1 to 253 bytes. Whether such a cluster exists is the exact
// asset check's to decide.
func validClusterName(s string) bool {
	if s == "" || len(s) > maxName || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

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
	requests Limiter          // charged one per request, before the body is read
	events   Limiter          // charged one per stored event
	refusals Limiter          // bounds the audit rows refusals write
	images   ImageExecutables // nil => no drift detection (drift.go)
	promote  *promotion       // nil => no alerts from events (promote.go)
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
	rows = append(rows, s.chargedDrift(ctx, p, s.driftRows(ctx, cluster, batch.Events, targets, Row{IngestedAt: now.UTC()}))...)
	if err := s.store.Insert(ctx, rows); err != nil {
		return Counts{}, total, fmt.Errorf("Deliver: %w", err)
	}
	s.promoteRows(ctx, p, rows)
	return counts, total, nil
}

// liveCluster returns the id of the cluster's own asset when it exists in the
// inventory as a Kubernetes cluster of exactly this name and is live. The id is
// "<cluster>/cluster", which another cluster's pod can also be named; the type
// and region of what is found decide.
func (s *Service) liveCluster(ctx context.Context, cluster string) (string, error) {
	if !validClusterName(cluster) {
		return "", ErrClusterNotFound
	}
	id := cluster + "/cluster"
	found, err := s.read(ctx, cluster, map[string]string{id: typeCluster})
	if err != nil {
		return "", fmt.Errorf("liveCluster: %w", err)
	}
	live, err := s.live(ctx, found)
	if err != nil {
		return "", fmt.Errorf("liveCluster: %w", err)
	}
	if !live[id] {
		return "", ErrClusterNotFound
	}
	return id, nil
}

const (
	typeCluster = "k8s_cluster"
	typePod     = "k8s_pod"
)

// read returns, for each wanted id (mapped to the asset type it must have), the
// asset found there, only when it is of that type and records this cluster as
// its region: an id built from request text is evidence of nothing until the
// asset it names says it is the right kind of thing in the right cluster.
func (s *Service) read(ctx context.Context, cluster string, want map[string]string) (map[string]asset.Asset, error) {
	out := map[string]asset.Asset{}
	if len(want) == 0 {
		return out, nil
	}
	ids := slices.Sorted(maps.Keys(want))
	found, err := s.assets.ByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	for _, a := range found {
		if want[a.ID] == a.Type && a.Region == cluster {
			out[a.ID] = a
		}
	}
	return out, nil
}

// live reports which of the assets are live.
func (s *Service) live(ctx context.Context, assets map[string]asset.Asset) (map[string]bool, error) {
	out := map[string]bool{}
	if len(assets) == 0 {
		return out, nil
	}
	ids, err := s.assets.LiveIDs(ctx, slices.Sorted(maps.Keys(assets)))
	if err != nil {
		return nil, fmt.Errorf("live: %w", err)
	}
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// attach returns, per event, the id of the asset it is about, or "" when none
// is found. It never guesses: only assets that exist at the exact id, are of the
// expected type, belong to this cluster and are live are used. A pod's owner
// metadata is trusted only from a live pod; otherwise Tetragon's own workload
// fields name the owner (GuardDuty's too), if that workload exists and is live.
func (s *Service) attach(ctx context.Context, cluster, clusterID string, events []Event) ([]string, error) {
	want := map[string]string{}
	for _, ev := range events {
		if id, ok := podID(cluster, ev); ok {
			want[id] = typePod
		}
		if id, typ, ok := namedWorkload(cluster, ev); ok {
			want[id] = typ
		}
	}
	known, err := s.read(ctx, cluster, want)
	if err != nil {
		return nil, fmt.Errorf("attach: %w", err)
	}
	owners := map[string]string{}
	for _, a := range known {
		if id, typ, ok := metadataOwner(a); ok && known[id].ID == "" {
			owners[id] = typ
		}
	}
	more, err := s.read(ctx, cluster, owners)
	if err != nil {
		return nil, fmt.Errorf("attach: %w", err)
	}
	maps.Copy(known, more)
	live, err := s.live(ctx, known)
	if err != nil {
		return nil, fmt.Errorf("attach: %w", err)
	}

	targets := make([]string, len(events))
	for i, ev := range events {
		pid, hasPod := podID(cluster, ev)
		if !hasPod {
			switch id, _, ok := namedWorkload(cluster, ev); {
			case ok && live[id]:
				targets[i] = id
			case ev.Namespace == "" && ev.Pod == "" && ev.Workload == "":
				targets[i] = clusterID
			}
			continue
		}
		if live[pid] {
			pod := known[pid]
			if !matchesPodObservation(ev, pod) {
				continue
			}
			targets[i] = pid
			if id, _, ok := metadataOwner(known[pid]); ok && live[id] {
				targets[i] = id
			}
			continue
		}
		if id, _, ok := namedWorkload(cluster, ev); ok && live[id] {
			targets[i] = id
		}
	}
	return targets, nil
}

// Delayed deliveries can name an older incarnation of a live pod.
func matchesPodObservation(ev Event, pod asset.Asset) bool {
	m := pod.Metadata
	if ev.PodUID != "" && m["pod_uid"] != "" && ev.PodUID != m["pod_uid"] {
		return false
	}
	if created := m["pod_created_at"]; created != "" {
		at, err := time.Parse(time.RFC3339Nano, created)
		if err != nil || ev.ObservedAt.Before(at) {
			return false
		}
	}
	return (ev.Workload == "" || ev.Workload == m["owner_name"]) &&
		(ev.WorkloadKind == "" || strings.EqualFold(ev.WorkloadKind, m["owner_kind"]))
}

// podID is the pod asset id an event names. It needs both namespace and pod.
func podID(cluster string, ev Event) (string, bool) {
	if ev.Namespace == "" || ev.Pod == "" {
		return "", false
	}
	return fmt.Sprintf("%s/pod/%s/%s", cluster, ev.Namespace, ev.Pod), true
}

// metadataOwner is the id and asset type of the workload a pod's own metadata
// names as its owner.
func metadataOwner(pod asset.Asset) (string, string, bool) {
	id, ok := checks.WorkloadOwnerID(pod)
	if !ok {
		return "", "", false
	}
	return id, "k8s_" + strings.ToLower(pod.Metadata["owner_kind"]), true
}

// workloadNamingSources are the sensors whose own event states the pod's owner
// workload (Tetragon's pod.workload, GuardDuty's kubernetesWorkloadDetails).
var workloadNamingSources = map[string]bool{SourceTetragon: true, SourceGuardDuty: true}

// namedWorkload is the workload an event names as the pod's owner: the
// fallback for a pod that is gone from the inventory, and the target of an
// event that names a workload and no pod (GuardDuty).
func namedWorkload(cluster string, ev Event) (string, string, bool) {
	if !workloadNamingSources[ev.Source] || ev.Workload == "" || ev.Namespace == "" {
		return "", "", false
	}
	return metadataOwner(asset.Asset{
		Type: typePod, Region: cluster,
		Metadata: map[string]string{"owner_kind": ev.WorkloadKind, "owner_name": ev.Workload, "namespace": ev.Namespace},
	})
}

func (s *Service) recordRefusal(ctx context.Context, p Principal, cluster string, events int, err error) {
	reason := refusalReason(err)
	if ok, _ := s.refusals.AllowN(p.caller()+"\x00"+reason, 1); !ok {
		log.FromContext(ctx).Warn().Str("reason", reason).Str("caller", p.caller()).
			Msg("runtime events refusal not audited: audit budget for this caller and reason is spent")
		return
	}
	target := cluster
	if !validClusterName(target) {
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
