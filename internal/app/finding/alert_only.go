package finding

import "strings"

// Alert-only findings (ADR 103). A critical runtime sensor event can be
// promoted to a finding so it reaches the alert channels, when an operator
// opts in (RUNTIME_EVENT_FINDINGS=critical). The event text comes from a
// sensor through an API key, so the finding is an alert and nothing more: it
// is never enriched or scored, never counted in an asset's risk, never
// prioritised, adjudicated, suppressed or remediated. Each of those paths
// checks AlertOnly (or, for SQL, NotAlertOnlyCond) at its own chokepoint.
const (
	// AlertOnlySource is the source of a promoted runtime sensor event.
	AlertOnlySource = "runtime_sensor"
	// AlertOnlyType is its finding type: deliberately not "threat", which the
	// threat band floors read.
	AlertOnlyType = "runtime_alert"
	// AlertOnlyIDPrefix starts every alert-only finding id, so a path that
	// holds only an id (a suppression request) can tell one apart without a
	// read. No other producer's id has it: they are hex digests or
	// provider-shaped.
	AlertOnlyIDPrefix = "rt-"
)

// NotAlertOnlyCond is the SQL filter every findings read that feeds risk or
// prioritisation applies.
const NotAlertOnlyCond = "source != '" + AlertOnlySource + "'"

// AlertOnly reports whether f is an alert-only finding.
func (f Finding) AlertOnly() bool { return f.Source == AlertOnlySource || AlertOnlyID(f.ID) }

// AlertOnlyID reports whether id names an alert-only finding.
func AlertOnlyID(id string) bool { return strings.HasPrefix(id, AlertOnlyIDPrefix) }
