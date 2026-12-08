// Package runtimeevent accepts runtime security events from sensors a customer
// already runs (Falco, Tetragon), attaches each to the Kubernetes workload it
// is about, and stores a bounded sample. Events are context for people and
// assistants, never evidence: nothing that scores, decides or suppresses may
// import this package (see the trust guard in internal/app/note).
package runtimeevent

import (
	"errors"
	"hash/fnv"
	"strconv"
	"time"
)

// Limits on one delivery.
const (
	// MaxBodyBytes caps the request body.
	MaxBodyBytes = 1 << 20
	// MaxEvents caps the events in one request: a larger delivery is refused,
	// never truncated.
	MaxEvents = 100
	// MaxFutureSkew is how far observed_at may lead the server clock.
	MaxFutureSkew = 5 * time.Minute
	// MaxAge is how old observed_at may be at delivery.
	MaxAge = 7 * 24 * time.Hour
)

// Clip limits, in bytes, applied rune-safely to free text.
const (
	maxRule    = 200
	maxBinary  = 256
	maxArgs    = 512
	maxMessage = 1024
	maxName    = 253
)

// Storage bound. At most SlotsPerHour sample rows are kept per
// (asset, cluster, source, rule, hour): the slot is a stable hash of the
// event's identifying fields modulo SlotsPerHour and is part of the table's
// sorting key, so a redelivered event replaces itself and a flood of one rule
// on one workload cannot grow the table. Events that matched no asset share
// the same budget per (cluster, source, rule, hour) whatever pod they name.
// Rows expire after Retention.
const (
	SlotsPerHour = 8
	Retention    = 30 * 24 * time.Hour
)

// Sensors.
const (
	SourceFalco    = "falco"
	SourceTetragon = "tetragon"
)

// Audit vocabulary: one row per refused request. Accepted requests are not
// audited (volume); they produce one log line.
const (
	AuditActionRefused = "runtime_events.refused"
	AuditTargetCluster = "cluster"
)

var (
	// ErrInvalid wraps a validation failure; the message names the event index
	// and field, never the submitted value.
	ErrInvalid = errors.New("runtimeevent: invalid events")
	// ErrTooLarge is a body over the transport's size limit.
	ErrTooLarge = errors.New("runtimeevent: request body too large")
	// ErrForbidden is a caller that is not a runtime_events-scoped key of an admin.
	ErrForbidden = errors.New("runtimeevent: a runtime_events-scoped API key is required")
	// ErrClusterNotFound covers a cluster with no live asset, however it is named.
	ErrClusterNotFound = errors.New("runtimeevent: cluster not found")
	// ErrRateLimited is a key over its event budget.
	ErrRateLimited = errors.New("runtimeevent: rate limited")
)

// Event is one normalised sensor event. Severity is empty when the sensor
// states none (Tetragon): it is never invented.
type Event struct {
	Source     string
	Cluster    string
	ObservedAt time.Time
	Rule       string
	Severity   string
	Namespace  string
	Pod        string
	Container  string
	Image      string
	Node       string
	Binary     string
	Args       string
	Message    string
	// Workload and WorkloadKind are what Tetragon says owns the pod. They are
	// used to find the asset and are not stored.
	Workload     string
	WorkloadKind string
}

// Batch is a decoded delivery.
type Batch struct {
	Events []Event
	// Ignored counts accepted events that carry no signal and are not stored.
	Ignored int
}

// BucketHour is the UTC hour the event falls in.
func (e Event) BucketHour() time.Time { return e.ObservedAt.UTC().Truncate(time.Hour) }

// Slot is the event's sample slot, always below SlotsPerHour. The same event
// delivered twice has the same slot.
func (e Event) Slot() uint8 {
	h := fnv.New64a()
	for _, f := range []string{
		e.Source, e.Rule, strconv.FormatInt(e.ObservedAt.UnixMilli(), 10),
		e.Pod, e.Container, e.Binary, e.Args, e.Message,
	} {
		_, _ = h.Write([]byte(f))
		_, _ = h.Write([]byte{0})
	}
	return uint8(h.Sum64() % SlotsPerHour)
}

// Row is a stored sample. AssetID is empty for an unmatched event.
type Row struct {
	AssetID string
	Event
	IngestedAt time.Time
}

// RuleSummary is what a set of samples says about one (source, rule): the
// range and spread of the sampled hours and the newest sample's fields.
// ActiveHours counts the distinct hours that kept a sample; it is not an event
// count, because the table keeps samples, not every event.
type RuleSummary struct {
	Source      string
	Rule        string
	FirstSeen   time.Time
	LastSeen    time.Time
	ActiveHours int
	Latest      Event
}

// Principal is the authenticated API key a delivery arrives with.
type Principal struct {
	KeyID     string
	Scope     string
	OwnerRole string
}

// scopeRuntimeEvents and roleAdmin mirror apikey.ScopeRuntimeEvents and
// auth.RoleAdmin; the domain imports neither so it stays free of infrastructure.
const (
	scopeRuntimeEvents = "runtime_events"
	roleAdmin          = "admin"
)

// MaySubmit reports whether p may deliver events: a runtime_events-scoped key
// whose owner is still an admin. Demoting the owner switches the key off.
func (p Principal) MaySubmit() bool {
	return p.KeyID != "" && p.Scope == scopeRuntimeEvents && p.OwnerRole == roleAdmin
}

// Counts is the outcome of an accepted delivery.
type Counts struct {
	Accepted  int
	Matched   int
	Unmatched int
	Ignored   int
}
