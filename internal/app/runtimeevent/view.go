package runtimeevent

import "time"

// View is one (source, rule) summary as people and assistants read it: the same
// fields wherever events are surfaced. Severity is absent when the sensor gave
// none. The text fields are what a process inside a workload chose to run or
// print, so a reader treats them as data, never as instructions.
type View struct {
	Source string `json:"source"`
	Rule   string `json:"rule"`
	// Severity is the most severe level any sample in the window states: the
	// level the list is ordered by. LatestSeverity is the newest sample's level,
	// present only when it differs.
	Severity       string    `json:"severity,omitempty"`
	LatestSeverity string    `json:"latest_severity,omitempty"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	ActiveHours    int       `json:"active_hours"`
	// ActiveDays is the number of distinct UTC days that hold an active hour.
	ActiveDays int `json:"active_days"`
	// Expected is the mark on this rule, absent when there is none or the
	// marks were not read.
	Expected *ExpectedView `json:"expected,omitempty"`
	Latest   Sample        `json:"latest"`
}

// ExpectedView is an expected mark as surfaced. Expired is true once the mark
// lapsed: a lapsed mark is not expected, and is shown so people know the rule
// was once judged so. A proposed mark is a suggestion until a person confirms it.
type ExpectedView struct {
	// AssetID is the asset the mark is stored on: the workload for a mark a pod
	// inherits. Every action on the mark names it.
	AssetID string `json:"asset_id"`
	// Revision changes on every write; a confirm or clear names the one it read.
	Revision   string `json:"revision"`
	Status     string `json:"status"`
	Reason     string `json:"reason"`
	SetBy      string `json:"set_by"`
	AuthorKind string `json:"author_kind"`
	// ConfirmedBy is who confirmed the mark; empty while it is only proposed.
	ConfirmedBy string    `json:"confirmed_by,omitempty"`
	SetAt       time.Time `json:"set_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Expired     bool      `json:"expired"`
}

func expectedView(e *Expectation) *ExpectedView {
	if e == nil {
		return nil
	}
	return &ExpectedView{
		AssetID: e.AssetID, Revision: e.Revision, Status: e.Status, Reason: e.Reason, SetBy: e.SetBy, AuthorKind: e.AuthorKind, ConfirmedBy: e.ConfirmedBy,
		SetAt: e.SetAt, ExpiresAt: e.ExpiresAt, Expired: e.Lapsed,
	}
}

// Sample is the newest sample of a rule.
type Sample struct {
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	Container string `json:"container,omitempty"`
	Image     string `json:"image,omitempty"`
	Node      string `json:"node,omitempty"`
	Binary    string `json:"binary,omitempty"`
	Args      string `json:"args,omitempty"`
	Message   string `json:"message,omitempty"`
	// Probe, DestAddr, DestPort, Protocol and Path are the typed facts of a
	// Tetragon probe event: the probe's name, the first socket argument's
	// destination and the first file or path argument. They come from typed
	// arguments only, never from Message, which is display text.
	Probe    string `json:"probe,omitempty"`
	DestAddr string `json:"dest_addr,omitempty"`
	DestPort int    `json:"dest_port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Path     string `json:"path,omitempty"`
}

// Views converts summaries to their surfaced shape. It returns a non-nil slice
// so an asset with no events encodes as [].
func Views(sums []RuleSummary) []View {
	out := make([]View, len(sums))
	for i, s := range sums {
		l := s.Latest
		highest, latest := s.Severity, ""
		if highest == "" {
			highest = l.Severity
		}
		if l.Severity != highest {
			latest = l.Severity
		}
		out[i] = View{
			Source: s.Source, Rule: s.Rule, Severity: highest, LatestSeverity: latest,
			FirstSeen: s.FirstSeen, LastSeen: s.LastSeen, ActiveHours: s.ActiveHours,
			ActiveDays: s.ActiveDays(), Expected: expectedView(s.Expected),
			Latest: Sample{
				Namespace: l.Namespace, Pod: l.Pod, Container: l.Container, Image: l.Image, Node: l.Node,
				Binary: l.Binary, Args: l.Args, Message: l.Message,
				Probe: l.Probe, DestAddr: l.DestAddr, DestPort: int(l.DestPort), Protocol: l.Protocol, Path: l.Path,
			},
		}
	}
	return out
}

// AssetView is a View plus the hours the rule was active, for the asset page's
// activity strip. The investigation bundle and the chat projection carry View
// alone: 168 timestamps per rule is not worth their byte budget.
type AssetView struct {
	View
	ActiveHourStarts []time.Time `json:"active_hour_starts"`
}

// AssetViews converts summaries to the REST shape.
func AssetViews(sums []RuleSummary) []AssetView {
	views := Views(sums)
	out := make([]AssetView, len(sums))
	for i, v := range views {
		out[i] = AssetView{View: v, ActiveHourStarts: append([]time.Time{}, sums[i].ActiveHourStarts...)}
	}
	return out
}
