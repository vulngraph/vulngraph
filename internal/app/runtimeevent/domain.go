// Package runtimeevent accepts runtime security events from sensors a customer
// already runs (Falco, Tetragon, Sysdig Secure, GuardDuty Runtime Monitoring), attaches each to the Kubernetes workload it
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
	// MaxEvents caps the JSON objects in one request, ignored ones included: a
	// larger delivery is refused, never truncated.
	MaxEvents = 1000
	// MaxFutureSkew is how far observed_at may lead the server clock.
	MaxFutureSkew = 5 * time.Minute
	// MaxAge is how old observed_at may be at delivery.
	MaxAge = Retention
)

// Clip limits, in bytes, applied rune-safely to free text.
const (
	maxRule    = 200
	maxBinary  = 256
	maxArgs    = 512
	maxMessage = 1024
	maxName    = 253
	// maxNamespace is a Kubernetes namespace's own limit (an RFC 1123 label).
	maxNamespace = 63
)

// Storage bound. The table's sorting key is
// (asset_id, cluster, source, bucket_hour, rule_slot, slot). RuleSlot is a
// stable hash of the rule name modulo RuleSlots and Slot a stable hash of the
// event's identifying fields modulo SlotsPerHour, so after merges at most
// RuleSlots * SlotsPerHour = 256 sample rows remain per (asset, cluster,
// source, hour), whatever rule names a sender invents: two rules that share a
// rule slot share its SlotsPerHour slots. Events that matched no asset share one
// such budget per (cluster, source, hour). A redelivered event lands in the
// same slot and replaces itself. Over time a key's volume is bounded by its
// rate limit and by Retention, which is also how far the readers look back.
const (
	SlotsPerHour = 8
	RuleSlots    = 32
	Retention    = 7 * 24 * time.Hour
)

// PageRules is how many rule summaries a read returns. A read fetches one more
// to learn whether others exist.
const PageRules = 50

// Sensors.
const (
	SourceFalco     = "falco"
	SourceTetragon  = "tetragon"
	SourceSysdig    = "sysdig"
	SourceGuardDuty = "guardduty"
)

// Sources lists every sensor a delivery can come from.
var Sources = []string{SourceFalco, SourceTetragon, SourceSysdig, SourceGuardDuty}

// severityLevels are Falco's eight priorities, most severe first.
var severityLevels = [...]string{"emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug"}

// SeverityRank orders severities for reads: emergency is 8 down to debug at 1.
// An unknown or empty severity (Tetragon states none, Falco may send a level
// outside its eight) ranks 0, after every known level: it is neither promoted
// above a stated "debug" nor read as milder than a stated "warning". The
// ClickHouse expression severityRankSQL must give the same ranks.
func SeverityRank(severity string) int {
	for i, l := range severityLevels {
		if l == severity {
			return len(severityLevels) - i
		}
	}
	return 0
}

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
	// ErrRateLimited is a key over its request or event budget.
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
	PodUID     string
	Pod        string
	Container  string
	Image      string
	Node       string
	Binary     string
	Args       string
	Message    string
	// Probe, DestAddr, DestPort, Protocol and Path are what a Tetragon probe's
	// typed arguments say: the probe's name, the first socket's destination and
	// the first file path. Empty (zero) when the event has none; never parsed
	// from Message.
	Probe    string
	DestAddr string
	DestPort uint16
	Protocol string
	Path     string
	// Workload and WorkloadKind are what Tetragon says owns the pod. They are
	// used to find the asset and are not stored.
	Workload     string
	WorkloadKind string
	// Exec is true when the event is a process starting (Tetragon
	// process_exec; Falco or Sysdig execve with proc.exepath), so Binary is
	// the path that was executed. Used for drift detection; not stored.
	Exec bool
}

// Batch is a decoded delivery.
type Batch struct {
	Events []Event
	// Ignored counts accepted events that carry no signal and are not stored.
	Ignored int
}

// BucketHour is the UTC hour the event falls in.
func (e Event) BucketHour() time.Time { return e.ObservedAt.UTC().Truncate(time.Hour) }

// RuleSlot is the event's rule slot, always below RuleSlots: a stable hash of
// the rule name alone.
func (e Event) RuleSlot() uint8 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(e.Rule))
	return uint8(h.Sum64() % RuleSlots)
}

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
// count, because the table keeps samples, not every event. ActiveHourStarts
// lists those hours, oldest first, UTC: at most Retention/1h = 168 values.
type RuleSummary struct {
	Source      string
	Rule        string
	FirstSeen   time.Time
	LastSeen    time.Time
	ActiveHours int
	// ActiveHourStarts are the distinct hour starts behind ActiveHours.
	ActiveHourStarts []time.Time
	// Severity is the most severe level any sample in the window states, empty
	// when none states one: the level a rule is ordered and shown by. The newest
	// sample's own level is Latest.Severity, which can be lower.
	Severity string
	Latest   Event
	// Expected is the person's or agent's mark on this rule, nil when there is
	// none or the marks were not read (SummaryPage.ExpectationsKnown).
	Expected *Expectation
}

// ActiveDays is how many distinct UTC days hold at least one active hour.
func (s RuleSummary) ActiveDays() int { return activeDays(s.ActiveHourStarts) }

// SummaryPage is a page of rule summaries, most severe first and newest
// last-seen first within a severity. More is true when the
// store held rules beyond the page, so the page is a lower bound, not a total.
//
// ExpectationsKnown is false when the expected marks were not read: Rules then
// carry none, which is not the same as nobody having marked a rule.
type SummaryPage struct {
	Rules             []RuleSummary
	More              bool
	ExpectationsKnown bool
	// MarkAssetID is the asset a mark set from this page belongs on; empty for
	// the unmatched page, which has no asset.
	MarkAssetID string
	// Impact is the read-side join of what the samples hit; nil when it is
	// not wired or the page has no rules.
	Impact *Impact
}

// Principal is the authenticated API key a delivery arrives with.
type Principal struct {
	KeyID     string
	Scope     string
	OwnerRole string
	// UserID is the signed-in user, set for a session and for a key's owner.
	UserID string
}

// caller names who a refusal is attributed to: the key, else the user, else
// nobody.
func (p Principal) caller() string {
	switch {
	case p.KeyID != "":
		return "key:" + p.KeyID
	case p.UserID != "":
		return "user:" + p.UserID
	}
	return "anonymous"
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
