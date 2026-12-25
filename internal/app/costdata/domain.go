// Package costdata stores and surfaces AWS Cost Explorer snapshots and
// spending anomalies. Snapshots are daily per-service cost points. Two rules
// flag a service: its latest day cost is more than 2× its 7-day rolling
// average AND the absolute delta exceeds $5 (the repository query); or its
// latest day cost exceeds the mean of its earlier days in the last 30 by
// several standard deviations and by at least $1 to $5, depending on how many
// earlier days there are (detectResourceAnomalies).
package costdata

import (
	"errors"
	"time"
)

// CostSnapshot is one (connector, service, date) cost data point.
type CostSnapshot struct {
	ID          string
	ConnectorID string
	AccountID   string
	Service     string
	CostUSD     float64
	PeriodDate  time.Time
	CollectedAt time.Time
}

// CostAnomaly describes a service whose spending spiked unexpectedly.
type CostAnomaly struct {
	ConnectorID   string
	Service       string
	LatestCostUSD float64
	RollingAvgUSD float64
	DeltaUSD      float64
	PeriodDate    time.Time
}

// SnapshotCount is what is durably stored for one connector: how many snapshot
// rows, and when the newest was written. It answers "has cost collection EVER
// worked for this account", which no in-memory attempt log can.
type SnapshotCount struct {
	Rows            int
	LastCollectedAt time.Time
}

// SpendSummary is billed AWS spend as Cost Explorer reported it: daily
// UnblendedCost of Usage records, per account and service, over the window
// ending at the newest day any enabled connector has stored. Nothing in it is
// estimated. An account with no rows in the window is listed unpriced, never
// as a $0 contribution, and a day with no rows from any account has Accounts 0.
type SpendSummary struct {
	Collected       bool // false: no stored row in the window, every figure is unknown
	WindowDays      int
	WindowStart     time.Time
	WindowEnd       time.Time // the newest stored day; Cost Explorer may still revise it
	LastCollectedAt time.Time
	TotalUSD        float64
	Daily           []DailySpend
	Services        []ServiceSpend
	Accounts        []AccountSpend
	Week            WeekChange
}

// DailySpend is one day's billed total across the accounts that reported it.
type DailySpend struct {
	Date     time.Time
	CostUSD  float64
	Accounts int
}

// ServiceSpend is one AWS service's billed total over the window, and over
// the two weeks Week compares (meaningful only when Week.Known).
type ServiceSpend struct {
	Service   string
	CostUSD   float64
	Last7USD  float64
	Prior7USD float64
}

// AccountSpend is one connector's billed total. Priced is false when it stored
// no row in the window: its spend is unknown, and CostUSD is then 0 only
// because a number must be something.
type AccountSpend struct {
	ConnectorID  string
	AccountID    string
	AccountKnown bool
	Outcome      string
	Priced       bool
	CostUSD      float64
	DaysReported int
	LatestDate   time.Time
}

// WeekChange compares the last seven complete days (the window's newest day is
// left out: Cost Explorer is still filling it) with the seven before. Known is
// false, with Reason, when fewer than 14 complete days are stored or a
// different number of accounts reported on some of those days, since a change
// in coverage would read as a change in spend.
type WeekChange struct {
	Known       bool
	Reason      string
	Last7Start  time.Time
	Last7End    time.Time
	Prior7Start time.Time
	Prior7End   time.Time
	Last7USD    float64
	Prior7USD   float64
}

// Opportunity is a resource the inventory shows billing while idle, priced
// from list prices: an estimate, never billed spend. Priced is false, with
// NotPricedReason, when a fact the price needs was not collected.
type Opportunity struct {
	AssetID         string
	Name            string
	Type            string
	Region          string
	AccountID       string
	Reason          string
	Evidence        string
	Action          string
	Priced          bool
	MonthlyUSD      float64
	PriceBasis      string
	NotPricedReason string
	Owner           string
	OwnerKnown      bool
	Environment     string
	LastSeen        time.Time
	// Stale is true when the resource was last seen over StaleAfter ago: it may
	// already be gone, so it is listed but not counted in the total.
	Stale bool
}

// OpportunityReport is the ranked idle set. MonthlyUSD sums the priced,
// current opportunities only; Truncated means the inventory held more than
// were read, so MonthlyUSD is a floor.
type OpportunityReport struct {
	Items        []Opportunity
	MonthlyUSD   float64
	Priced       int
	NotPriced    int
	Stale        int
	Truncated    bool
	PricingBasis string
}

var ErrNotFound = errors.New("costdata: not found")

// ErrOpportunitiesUnavailable is returned when no inventory source is wired.
// An empty report would read as "nothing to save".
var ErrOpportunitiesUnavailable = errors.New("costdata: savings opportunities need the asset inventory")
