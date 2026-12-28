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

// CurrentMetric tags the rows collected on today's basis. Readers use only
// rows with it, so rows of an earlier basis never mix into a total.
const CurrentMetric = "amortized_excl_credit_refund_tax"

// CostBasis says what the collected figure is, for the page and MCP.
const CostBasis = "AWS Cost Explorer AmortizedCost, USD: on-demand usage, usage covered by a Savings Plan or Reserved Instance at its effective rate (commitment fees spread over the term), Support and other fees. Credits, refunds and tax are excluded."

// SnapshotRetentionDays is how long snapshots are kept. The summary and the
// anomaly rules read at most 30 days.
const SnapshotRetentionDays = 90

// ConnectorRef is an enabled AWS connector: the population spend coverage is
// counted over.
type ConnectorRef struct {
	ID   string
	Name string
}

// CostSnapshot is one (connector, account, service, date) cost data point.
// ConnectorID is who read it; AccountID is the AWS account it belongs to.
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
	LatestPeriod    time.Time
}

// SpendSummary is AWS spend as Cost Explorer reported it, on the collected
// basis (CostBasis): daily amortized cost per AWS account and service, over
// the window ending at the newest day any enabled connector stored. Nothing in
// it is estimated. Spend is keyed by the AWS account it belongs to, so an
// account read by two connectors (an organization's management account and
// the member's own connector) counts once. A connector with no rows in the
// window is listed unpriced, never as a $0 contribution, and a day with no
// rows has Accounts 0.
type SpendSummary struct {
	Collected       bool // false: no stored row in the window, every figure is unknown
	WindowDays      int
	WindowStart     time.Time
	WindowEnd       time.Time
	LastCollectedAt time.Time
	TotalUSD        float64
	Daily           []DailySpend
	Services        []ServiceSpend
	Accounts        []AccountSpend
	Connectors      []ConnectorCoverage
	Week            WeekChange
}

// DailySpend is one day's total across the accounts that reported it.
// Provisional is true when the day is some connector's newest stored day,
// which Cost Explorer may still revise.
type DailySpend struct {
	Date        time.Time
	CostUSD     float64
	Accounts    int
	Provisional bool
}

// ServiceSpend is one AWS service's total over the window, and over the two
// weeks Week compares (meaningful only when Week.Known).
type ServiceSpend struct {
	Service   string
	CostUSD   float64
	Last7USD  float64
	Prior7USD float64
}

// AccountSpend is one AWS account's total. AccountKnown is false when the
// rows name no account (collected before spend was keyed by account), and
// AccountID is then the connector's id.
type AccountSpend struct {
	AccountID    string
	AccountKnown bool
	CostUSD      float64
	DaysReported int
	LatestDate   time.Time
	Connectors   []string
}

// ConnectorCoverage is one enabled AWS connector and what it stored in the
// window. Priced is false when it stored nothing: its accounts' spend is
// unknown unless another connector reported them.
type ConnectorCoverage struct {
	ConnectorID  string
	Name         string
	AccountID    string
	AccountKnown bool
	Outcome      string
	Priced       bool
	Accounts     int
	LatestDate   time.Time
}

// WeekChange compares the last seven complete days with the seven before.
// The last complete day is the day before the earliest connector's newest
// day: each connector's newest day is provisional. Known is false, with
// Reason, when fewer than 14 complete days are stored or the set of accounts
// reporting differs on any of those days, since a change in coverage would
// read as a change in spend.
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
	Category        string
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
	// DNSRecords are the DNS records that still resolve to the resource: a
	// record left behind when it is released or deleted dangles, a subdomain
	// takeover risk. DNSKnown is false, with DNSUnknownReason, when the link
	// could not be read: unknown, never "no records". DNSFindingsKnown is
	// false when the takeover findings on the records could not be read.
	// DNSNote states what the link means for this item, gaps included.
	DNSKnown            bool
	DNSUnknownReason    string
	DNSRecords          []DNSRecordLink
	DNSRecordsTruncated bool
	DNSFindingsKnown    bool
	DNSNote             string
}

// DNSRecordLink is one DNS record that resolves to an idle resource, with
// the open subdomain-takeover finding on it, if any (FindingID empty: none
// open, or DNSFindingsKnown false).
type DNSRecordLink struct {
	RecordID     string
	Name         string
	RecordType   string
	MatchedValue string
	FindingID    string
	CheckID      string
}

// OpportunityReport is the ranked idle set, current resources only.
// MonthlyUSD sums the priced items. MonthlyKnown is false when no figure can
// be given (the idle types were not collected recently, or idle resources
// exist and none could be priced); MonthlyIsFloor is true when the real
// figure can only be higher (unpriced, stale or truncated resources exist).
type OpportunityReport struct {
	Items          []Opportunity
	MonthlyUSD     float64
	MonthlyKnown   bool
	MonthlyIsFloor bool
	Priced         int
	NotPriced      int
	Stale          int
	// Unassessed counts the resources whose idleness could not be decided
	// because a fact it depends on was not read.
	Unassessed int
	Truncated  bool
	// Unread names the idle types with no live inventory, whose waste is unknown.
	Unread       []string
	PricingBasis string
}

// CategoryHygiene is an orphaned or forgotten resource: billed while nothing
// uses it. It is the only category priced today; rightsizing (a used resource
// that is larger than its load) needs utilisation data that is not collected.
const CategoryHygiene = "hygiene"

// Savings sort orders: by estimated monthly saving, largest or smallest
// first. Unpriced items come last in both, since their saving is unknown.
const (
	SortSavingDesc = "saving_desc"
	SortSavingAsc  = "saving_asc"
)

// Savings group dimensions.
const (
	GroupByCategory = "category"
	GroupByAccount  = "account"
	GroupByRegion   = "region"
	GroupByType     = "type"
	GroupByReason   = "reason"
)

// OpportunityQuery narrows, orders, groups and pages the idle set. Empty
// filter fields match everything. Limit 0 means every matching item.
// DNSDangling, when set, keeps the items whose DNS link is known and has
// records (true) or has none (false); an item whose link is unknown matches
// neither.
type OpportunityQuery struct {
	Category    string
	Reason      string
	AccountID   string
	Region      string
	Type        string
	DNSDangling *bool
	Sort        string
	GroupBy     string
	Offset      int
	Limit       int
}

// OpportunityGroup is one group's totals over the matching items.
// MonthlyIsFloor is true when the group's real figure can only be higher.
type OpportunityGroup struct {
	Key            string
	Count          int
	Priced         int
	NotPriced      int
	MonthlyUSD     float64
	MonthlyIsFloor bool
}

// OpportunityView is one page of the matching items, with totals over every
// matching item (not only the page). MatchedKnown is false when no figure
// can be given for the match; MatchedIsFloor when it can only be higher.
// NextOffset is -1 when no item follows the page.
type OpportunityView struct {
	Items          []Opportunity
	Matched        int
	MatchedUSD     float64
	MatchedKnown   bool
	MatchedIsFloor bool
	Groups         []OpportunityGroup
	NextOffset     int
}

var ErrNotFound = errors.New("costdata: not found")

// ErrInvalidQuery is an OpportunityQuery with an unknown sort, group or a
// negative page bound.
var ErrInvalidQuery = errors.New("costdata: invalid savings query")

// ErrOpportunitiesUnavailable is returned when no inventory source is wired.
// An empty report would read as "nothing to save".
var ErrOpportunitiesUnavailable = errors.New("costdata: savings opportunities need the asset inventory")
