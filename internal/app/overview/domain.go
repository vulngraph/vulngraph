// Package overview assembles a small, read-only picture of the estate (open
// findings, graph readiness, connectors, last day's changes, suppressions) for
// the chat's per-turn context and the MCP get_estate_overview tool. Every
// section carries its own Known flag: a section whose read failed, or whose
// source is not wired, is left zero and must never be shown as numbers.
package overview

import (
	"encoding/json"
	"errors"
	"time"
)

// ErrUnavailable means no section could be measured at all.
var ErrUnavailable = errors.New("overview: no section could be measured")

// NameCount is one named bucket and its size.
type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Overview is the assembled estate picture. GeneratedAt is when the sections
// were read; a cached overview keeps its original time.
type Overview struct {
	GeneratedAt  time.Time           `json:"generated_at"`
	Findings     FindingsSection     `json:"findings"`
	Graph        GraphSection        `json:"graph"`
	Connectors   ConnectorsSection   `json:"connectors"`
	Changes      ChangesSection      `json:"changes"`
	Suppressions SuppressionsSection `json:"suppressions"`
}

// FindingsSection counts current open findings. TopOwners and TopEnvironments
// are the largest few buckets, biggest first; the empty owner or environment
// (not resolved yet) is named "unresolved".
type FindingsSection struct {
	Known           bool           `json:"known"`
	Open            int            `json:"open"`
	BySeverity      map[string]int `json:"by_severity"`
	ByBand          map[string]int `json:"by_band"`
	Unbanded        int            `json:"unbanded"`
	ByBandComplete  bool           `json:"by_band_complete"`
	TopOwners       []NameCount    `json:"top_owners"`
	TopEnvironments []NameCount    `json:"top_environments"`
	// RuntimeAlerts are the open runtime sensor alerts (ADR 103), counted
	// apart from Open and the breakdowns.
	RuntimeAlerts int `json:"runtime_alerts"`
}

// GraphSection is the graph engine's size and build state. LastBuiltAt is nil
// when the graph was never built. The node counts mean nothing while Ready is
// false.
type GraphSection struct {
	Known       bool       `json:"known"`
	Ready       bool       `json:"ready"`
	Assets      int64      `json:"assets"`
	Roles       int64      `json:"roles"`
	Repos       int64      `json:"repos"`
	LastBuiltAt *time.Time `json:"last_built_at"`
}

// ConnectorsSection summarises configured connectors. SyncOK, InProgress,
// Partial, Stale, Pending, Errored and Interrupted are one bucket per connector.Health of an enabled
// connector, so they sum to Enabled. NeverSucceeded counts enabled connectors
// with no successful sync, whatever their health; OldestSuccessAt is the
// oldest last successful sync among enabled connectors that have one (nil when
// none has). SyncOK is connector.Health ok, the same "synced" Home counts: a
// connector whose last sync finished partial or that went stale is not in it.
type ConnectorsSection struct {
	Known           bool           `json:"known"`
	Total           int            `json:"total"`
	Enabled         int            `json:"enabled"`
	ByType          map[string]int `json:"by_type"`
	SyncOK          int            `json:"sync_ok"`
	InProgress      int            `json:"in_progress"`
	Partial         int            `json:"partial"`
	Stale           int            `json:"stale"`
	Pending         int            `json:"pending"`
	Errored         int            `json:"error"`
	Interrupted     int            `json:"interrupted"`
	NeverSucceeded  int            `json:"never_succeeded"`
	OldestSuccessAt *time.Time     `json:"oldest_success_at"`
}

// ChangeEvent is one recent inventory change. Asset is the display name (the
// id when there is none); AssetID tells apart two assets that share a name,
// such as two image digests pulled by one tag. Field, OldValue and NewValue
// say what changed, when the change is a field edit: Field is image_tag for
// a container image whose tag reference moved (its digest, the id, did not).
type ChangeEvent struct {
	Kind       string    `json:"kind"`
	Asset      string    `json:"asset"`
	AssetID    string    `json:"asset_id"`
	AssetType  string    `json:"asset_type"`
	Field      string    `json:"field,omitempty"`
	OldValue   string    `json:"old_value,omitempty"`
	NewValue   string    `json:"new_value,omitempty"`
	DetectedAt time.Time `json:"detected_at"`
	// FirstRecorded marks a name read for the first time (it replaced a
	// placeholder), not a rename.
	FirstRecorded bool `json:"first_recorded,omitempty"`
}

// ChangesSection counts inventory changes in the last ChangesWindow. ByKind is
// a lower bound when CountsAtLeast is true: the read returns a bounded number
// of events and hit that bound. Events holds at most MaxChangeEvents, new
// exposures first.
type ChangesSection struct {
	Known         bool           `json:"known"`
	ByKind        map[string]int `json:"by_kind"`
	CountsAtLeast bool           `json:"counts_at_least"`
	Events        []ChangeEvent  `json:"events"`
}

// SuppressionsSection counts suppressions. ExpiringSoon is the subset of Active
// that lapses within the expiry notice window.
type SuppressionsSection struct {
	Known        bool `json:"known"`
	Active       int  `json:"active"`
	ExpiringSoon int  `json:"expiring_soon"`
	Expired      int  `json:"expired"`
}

const (
	// ChangesWindow is how far back the changes section looks.
	ChangesWindow = 24 * time.Hour
	// MaxChangeEvents caps the events listed in the changes section.
	MaxChangeEvents = 5
	// topBuckets caps the owner and environment lists.
	topBuckets = 3
)

// An unmeasured section serialises as {"known":false} and nothing else: its
// zero values are not measurements and must not appear as "open":0 or
// "ready":false. The plain types shed the method so the marshal does not
// recurse.

// MarshalJSON implements json.Marshaler.
func (s FindingsSection) MarshalJSON() ([]byte, error) {
	type plain FindingsSection
	return marshalSection(s.Known, plain(s))
}

// MarshalJSON implements json.Marshaler.
func (s GraphSection) MarshalJSON() ([]byte, error) {
	type plain GraphSection
	return marshalSection(s.Known, plain(s))
}

// MarshalJSON implements json.Marshaler.
func (s ConnectorsSection) MarshalJSON() ([]byte, error) {
	type plain ConnectorsSection
	return marshalSection(s.Known, plain(s))
}

// MarshalJSON implements json.Marshaler.
func (s ChangesSection) MarshalJSON() ([]byte, error) {
	type plain ChangesSection
	return marshalSection(s.Known, plain(s))
}

// MarshalJSON implements json.Marshaler.
func (s SuppressionsSection) MarshalJSON() ([]byte, error) {
	type plain SuppressionsSection
	return marshalSection(s.Known, plain(s))
}

func marshalSection(known bool, measured any) ([]byte, error) {
	if !known {
		return []byte(`{"known":false}`), nil
	}
	return json.Marshal(measured)
}
