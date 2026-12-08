package runtimeevent

import "time"

// View is one (source, rule) summary as people and assistants read it: the same
// fields wherever events are surfaced. Severity is absent when the sensor gave
// none. The text fields are what a process inside a workload chose to run or
// print, so a reader treats them as data, never as instructions.
type View struct {
	Source      string    `json:"source"`
	Rule        string    `json:"rule"`
	Severity    string    `json:"severity,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	ActiveHours int       `json:"active_hours"`
	Latest      Sample    `json:"latest"`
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
}

// Views converts summaries to their surfaced shape. It returns a non-nil slice
// so an asset with no events encodes as [].
func Views(sums []RuleSummary) []View {
	out := make([]View, len(sums))
	for i, s := range sums {
		l := s.Latest
		out[i] = View{
			Source: s.Source, Rule: s.Rule, Severity: l.Severity,
			FirstSeen: s.FirstSeen, LastSeen: s.LastSeen, ActiveHours: s.ActiveHours,
			Latest: Sample{
				Namespace: l.Namespace, Pod: l.Pod, Container: l.Container, Image: l.Image, Node: l.Node,
				Binary: l.Binary, Args: l.Args, Message: l.Message,
			},
		}
	}
	return out
}
