package costdata

import "time"

// Usage families, as the collector names them (collectaws.UsageFamily*).
const (
	UsageFamilyEC2     = "ec2_compute"
	UsageFamilyBedrock = "bedrock"
)

// UsageSnapshot is one (connector, account, usage family, usage type, date)
// row of the security usage query: cost and usage quantity per usage type.
type UsageSnapshot struct {
	ConnectorID string
	AccountID   string
	Family      string
	UsageType   string
	CostUSD     float64
	UsageQty    float64
	PeriodDate  time.Time
}

// UsageTypeSeen is a usage type with positive stored spend in any account
// of an enabled AWS connector, and the first day it had it: the evidence of
// which regions the organization uses.
type UsageTypeSeen struct {
	Family    string
	UsageType string
	FirstDay  time.Time
}

// UsageStatus is the outcome of a connector's latest security usage query
// (one of the Outcome* values) and the days it covered. WindowStart and
// WindowEnd are set when the query answered (ok or empty): Cost Explorer then
// reported every day between them, so a usage type absent on one of those
// days had no spend that day.
type UsageStatus struct {
	ConnectorID string
	Outcome     string
	AttemptAt   time.Time
	WindowStart time.Time
	WindowEnd   time.Time
}

// Answered reports whether the query returned an answer covering its window.
func (u UsageStatus) Answered() bool {
	return (u.Outcome == OutcomeOK || u.Outcome == OutcomeEmpty) && !u.WindowEnd.IsZero()
}

// SecurityThresholds tune the security spend rules (COST_SECURITY_*).
type SecurityThresholds struct {
	// MinDailyUSD is the smallest daily cost a rule reports.
	MinDailyUSD float64
	// SpikeMultiple is how many times its baseline daily mean a day must be.
	SpikeMultiple float64
	// MinBaselineDays is the fewest days of account history before the
	// evaluated days that an account needs to be judged at all.
	MinBaselineDays int
	// EvalDays is how many of the newest days are evaluated; the earlier days
	// of the window are the baseline.
	EvalDays int
	// InstanceClasses are the EC2 instance classes ("p", "g", "inf") whose
	// first appearance in an account is reported.
	InstanceClasses []string
	// AllowedRegions count as used by the organization whatever the baseline
	// holds.
	AllowedRegions []string
}

// DefaultSecurityThresholds are the thresholds when nothing is configured.
func DefaultSecurityThresholds() SecurityThresholds {
	return SecurityThresholds{
		MinDailyUSD:     20,
		SpikeMultiple:   3,
		MinBaselineDays: 7,
		EvalDays:        2,
		InstanceClasses: []string{"p", "g", "inf", "trn", "dl", "x"},
	}
}

// Security spend rules. Each finding is one rule on one subject.
const (
	RuleBedrockNoBaseline    = "bedrock_no_baseline"
	RuleBedrockSpike         = "bedrock_spike"
	RuleBedrockUnusualRegion = "bedrock_unusual_region"
	RuleEC2Spike             = "ec2_spike"
	RuleEC2NewFamily         = "ec2_new_instance_family"
	RuleEC2NewLargeType      = "ec2_new_large_instance_type"
	RuleEC2UnusualRegion     = "ec2_unusual_region"
)

// Threat categories a rule suggests.
const (
	ThreatLLMjacking   = "llmjacking"
	ThreatCryptomining = "cryptomining"
)

// SecurityAnomaly is spend that suggests compromise: Bedrock use an account
// or region never had (LLMjacking), or EC2 instance spend of a kind or in a
// place the baseline never had (cryptomining). Every amount is Cost Explorer
// AmortizedCost in USD on ObservedDate, the costliest evaluated day.
type SecurityAnomaly struct {
	Rule   string
	Threat string
	Family string
	// Subject is what the rule judged beyond account and region: the
	// instance family or type for the EC2 family and type rules, else "".
	Subject   string
	AccountID string
	// Region is set when RegionKnown. RegionCode is set when it is not: the
	// usage-type prefix no region is known for ("" when there was none).
	Region      string
	RegionCode  string
	RegionKnown bool
	// UsageTypes are the usage types the amount sums, costliest first.
	UsageTypes []string
	Reason     string
	AmountUSD  float64
	UsageQty   float64
	// BaselineKnown is false when the subject had no spend at all in the
	// baseline ("no baseline"); BaselineUSD is then 0 and is not a mean.
	BaselineKnown bool
	BaselineUSD   float64
	BaselineDays  int
	BaselineStart time.Time
	BaselineEnd   time.Time
	ObservedDate  time.Time
	EvalStart     time.Time
	EvalEnd       time.Time
	// Provisional is true when ObservedDate is the newest collected day,
	// which Cost Explorer may still revise upward.
	Provisional bool
}

// Detector statuses: evaluated means every enabled AWS connector's accounts
// were judged; partial that some were and some are unknown; unknown that
// none could be judged; not_enabled that the input cannot exist (collection
// off, or Cost Explorer refused).
const (
	SecurityEvaluated  = "evaluated"
	SecurityPartial    = "partial"
	SecurityUnknown    = "unknown"
	SecurityNotEnabled = "not_enabled"
)

// SecurityConnectorStatus is whether one connector's usage could be judged,
// and why not.
type SecurityConnectorStatus struct {
	ConnectorID string
	Name        string
	Status      string
	Reason      string
	WindowStart time.Time
	WindowEnd   time.Time
}

// SecurityAccountStatus is an account the evaluated usage names but whose
// history is too short to judge.
type SecurityAccountStatus struct {
	AccountID    string
	Status       string
	Reason       string
	HistoryDays  int
	FirstSeenDay time.Time
}

// SecurityReport is the detector's answer. Anomalies are meaningful only for
// the accounts judged: an empty list under status unknown or not_enabled is
// "not measured", never "nothing found".
type SecurityReport struct {
	Status            string
	Reason            string
	Thresholds        SecurityThresholds
	Connectors        []SecurityConnectorStatus
	Accounts          []SecurityAccountStatus
	AccountsEvaluated int
	OrgRegions        []string
	// RegionRulesStatus is whether the unusual-region rules ran: evaluated,
	// or unknown with RegionRulesReason when the regions the organization
	// uses could not be read in full, so no region can be called unused.
	RegionRulesStatus string
	RegionRulesReason string
	Anomalies         []SecurityAnomaly
}
