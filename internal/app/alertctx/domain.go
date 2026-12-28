// Package alertctx answers "what does the graph know about the thing this alert
// is about?". Alerts carry IPs, ARNs, instance ids, hostnames and emails, not
// graph asset ids, so it first resolves each identifier to assets and then
// assembles a bounded context per asset: exposure, blast radius, open findings
// and (for identities) privilege escalation. Read-only; serves both the REST
// endpoint and the MCP get_alert_context tool.
package alertctx

import (
	"errors"
	"time"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Bounds on one request and its response.
const (
	MaxIdentifiers       = 10
	MaxAssets            = 5
	MaxMatchesPerID      = 5
	MaxTop               = 5
	MaxTypes             = 10
	maxFieldLen          = 200
	findingsFetchLimit   = 200
	blastDepth           = graphschema.BlastDepthBySeed
	candidateIDLimit     = 200
	subLookupConcurrency = 4
)

var (
	ErrNoIdentifiers  = errors.New("alertctx: at least one identifier is required")
	ErrTooManyIDs     = errors.New("alertctx: too many identifiers")
	ErrEmptyIdentfier = errors.New("alertctx: identifier is empty")
	// ErrUnresolved: no live asset matches the identifier.
	ErrUnresolved = errors.New("alertctx: no live asset matches the identifier")
	// ErrAmbiguous: more than one live asset matches and none by exact id, so
	// picking one would let a same-named resource stand in for the real one.
	ErrAmbiguous = errors.New("alertctx: the identifier matches more than one asset")
	// ErrLookupFailed: a lookup errored or was cut off, so whether the
	// identifier names one asset is not known.
	ErrLookupFailed = errors.New("alertctx: the identifier could not be resolved")
)

// MatchType says which asset attribute an identifier matched.
type MatchType string

const (
	MatchID         MatchType = "id"
	MatchARN        MatchType = "arn"
	MatchInstanceID MatchType = "instance_id"
	MatchIP         MatchType = "ip"
	MatchDNS        MatchType = "dns"
	MatchEmail      MatchType = "email"
	MatchK8s        MatchType = "k8s"
	MatchName       MatchType = "name"
)

// Confidence grades how likely a match is the intended asset.
type Confidence string

const (
	// ConfExact: a globally unique identifier equals the asset id.
	ConfExact Confidence = "exact"
	// ConfHigh: a public attribute equal to the identifier; unique in practice.
	ConfHigh Confidence = "high"
	// ConfMedium: the attribute can legitimately repeat (private IPs across
	// VPCs, namespace/name across clusters).
	ConfMedium Confidence = "medium"
	// ConfLow: a bare name equality; names are not unique.
	ConfLow Confidence = "low"
)

func (c Confidence) rank() int {
	switch c {
	case ConfExact:
		return 3
	case ConfHigh:
		return 2
	case ConfMedium:
		return 1
	default:
		return 0
	}
}

// Resolution statuses for one input identifier.
const (
	StatusResolved   = "resolved"
	StatusUnresolved = "unresolved"
	// StatusLookupFailed means the lookup itself errored: the identifier may
	// well exist. Distinct from unresolved, which is a successful empty answer.
	StatusLookupFailed = "lookup_failed"
)

// Match links one identifier to one asset.
type Match struct {
	AssetID    string
	MatchType  MatchType
	Confidence Confidence
}

// Resolution is the outcome for one input identifier. Every input appears in
// the result exactly once, resolved or not.
type Resolution struct {
	Input      string
	Normalized string // what was actually looked up (e.g. role ARN for a session ARN)
	Status     string
	Reason     string // set for unresolved / lookup_failed
	Matches    []Match
	// MoreMatches is true when more assets matched than MaxMatchesPerID.
	MoreMatches bool
}

// Availability is embedded in every context section. The zero value means the
// section was not measured, so a forgotten or failed section can never read as
// "no risk".
type Availability struct {
	Known  bool
	Reason string // why the section is unavailable, when !Known
}

// AssetSummary is the identity of a resolved asset. Free-text fields originate
// from cloud data and are untrusted.
type AssetSummary struct {
	ID        string
	Name      string
	Type      string
	Provider  string
	AccountID string
	Region    string
	// Environment is asset.ClassifyEnvironment's verdict (prod, staging, dev or
	// unknown, never empty), the one the asset API serves; EnvironmentSource
	// names its evidence, empty when unknown.
	Environment       string
	EnvironmentSource string
	// Owner is the ADR 089 owner (asset ResolveOwner), the one the asset API
	// serves, and OwnerSource its tier: tag, codeowners, iac, none (resolved:
	// nobody owns it) or unknown (not resolved). Owner is empty for the last two.
	Owner       string
	OwnerSource string
	PublicIP    string
	PrivateIP   string
	Domain      string
	RiskScore   uint8
	// RiskScoreSource says which score RiskScore is: the graph-propagated one
	// The graph engine serves, or the pre-propagation value on the ClickHouse asset row.
	RiskScoreSource RiskScoreSource
	LastSeen        time.Time
}

// RiskScoreSource names where an asset's risk score came from.
type RiskScoreSource string

const (
	// RiskSourceEngine: the post-BFS score the graph engine serves, raised by the risk of
	// what the asset can reach.
	RiskSourceEngine RiskScoreSource = "graph"
	// RiskSourceStored: the ClickHouse asset row's score, without propagation;
	// served when the graph engine is unavailable or does not hold the asset.
	RiskSourceStored RiskScoreSource = "stored"
)

// Exposure is whether the asset is directly internet-exposed. Tier is the
// graded answer (confirmed, possible or none); ExposedToInternet is true for
// confirmed and possible. An exposure that could not be established is not
// Known, never "not exposed".
type Exposure struct {
	Availability
	ExposedToInternet bool
	Tier              string
}

// ReachableAsset is one high-value asset in a blast radius.
type ReachableAsset struct {
	ID       string
	Name     string
	Type     string
	MaxScore uint8 // worst open finding score
	// RiskUnknown: MaxScore is not the asset's risk: a container image whose
	// findings sit on its packages, or an asset whose findings are all
	// unscored (asset.RiskUnmeasured).
	RiskUnknown bool
}

// Blast is the attacker-direction blast radius summary.
type Blast struct {
	Availability
	Count        int // reachable assets, excluding the asset itself
	ByType       map[string]int
	TopReachable []ReachableAsset
	// RiskKnown: the reachable assets' finding rollup was read, so
	// TopReachable ranks them by it; false leaves TopReachable empty.
	RiskKnown bool
	// Truncated: the walk hit its node budget, or ByType / TopReachable were cut.
	Truncated bool
	// LowerBound says why Count is a floor (asset.BlastRadius.LowerBound).
	LowerBound string
}

// FindingRef is one open finding, trimmed for transport.
type FindingRef struct {
	ID            string
	Title         string
	Severity      string
	Score         uint8
	ScoreKnown    bool
	CheckID       string
	MustFixClass  string
	MustFixReason string
}

// Findings summarises open findings on the asset.
type Findings struct {
	Availability
	Total      int
	BySeverity map[string]int
	// KnownExploited counts the known-exploited findings among Total.
	KnownExploited int
	// RuntimeAlerts counts the alert-only runtime sensor findings (ADR 103),
	// which Total, BySeverity, MustFix and Top leave out: an alert is not an
	// open critical finding to fix.
	RuntimeAlerts int
	// MustFix and Top are read from the fetched page, the worst first.
	MustFix []FindingRef
	Top     []FindingRef
	// Truncated: more findings exist than were counted, so Total, BySeverity
	// and KnownExploited are lower bounds. A full page counted in full
	// (WithFindingCounts) is not truncated.
	Truncated bool
}

// Privileges is the privilege-escalation view of an identity, from CIEM
// findings.
type Privileges struct {
	Availability
	CanEscalate bool
	// Techniques lists the CIEM rule ids (check ids) of detected paths.
	Techniques []string
}

// AssetContext is everything known about one resolved asset.
type AssetContext struct {
	Asset      AssetSummary
	MatchedBy  []IdentifierMatch
	Exposure   Exposure
	Blast      Blast
	Findings   Findings
	Privileges *Privileges // nil for assets that are not identities
	Summary    string
}

// IdentifierMatch records which input identifier led to an asset.
type IdentifierMatch struct {
	Input      string
	MatchType  MatchType
	Confidence Confidence
}

// Result is the full answer to one request.
type Result struct {
	Identifiers []Resolution
	Assets      []AssetContext
	// OmittedAssets lists resolved asset ids beyond MaxAssets that were not expanded.
	OmittedAssets []string
	Truncated     bool
	Summary       string
}
