package assetctx

import (
	"encoding/json"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// findingWire is a FindingView on the wire: the snake_case keys of the REST
// finding response, with enrichment_state beside the score so a reader can
// tell a finding that was never enriched from one scored zero. Timestamps that
// were never set are null, never the 1970 epoch. must_fix_reason and
// public_access are the values GET /api/findings serves (the *Shown helpers).
type findingWire struct {
	ID              string            `json:"id"`
	Source          string            `json:"source"`
	Type            string            `json:"type"`
	Severity        string            `json:"severity"`
	Title           string            `json:"title"`
	Description     string            `json:"description,omitempty"`
	ResourceType    string            `json:"resource_type,omitempty"`
	ResourceID      string            `json:"resource_id,omitempty"`
	ResourceName    string            `json:"resource_name,omitempty"`
	Region          string            `json:"region,omitempty"`
	CheckID         string            `json:"check_id,omitempty"`
	Remediation     string            `json:"remediation,omitempty"`
	DetectedAt      time.Time         `json:"detected_at"`
	FirstDetectedAt *time.Time        `json:"first_detected_at"`
	Metadata        map[string]string `json:"metadata,omitempty"`

	EnrichmentState finding.EnrichmentState `json:"enrichment_state"`
	EnrichedAt      *time.Time              `json:"enriched_at"`
	Score           uint8                   `json:"score"`
	ScoreKnown      bool                    `json:"score_known"`
	ScoreBand       string                  `json:"score_band"`
	KnownExploited  bool                    `json:"known_exploited"`
	// Dependents is served only beside DependentsKnown true
	// (finding.Finding.DependentsKnown): unknown is never 0.
	Dependents           *uint16 `json:"dependents,omitempty"`
	DependentsKnown      bool    `json:"dependents_known"`
	DependentsLowerBound bool    `json:"dependents_lower_bound,omitempty"`
	Unused               bool    `json:"unused,omitempty"`
	SafetyClass          string  `json:"safety_class"`
	FixTarget            string  `json:"fix_target,omitempty"`
	MustFixClass         string  `json:"must_fix_class"`
	MustFixReason        string  `json:"must_fix_reason,omitempty"`
	PublicAccess         string  `json:"public_access,omitempty"`
	OwnerTeam            string  `json:"owner_team,omitempty"`
	OwnerSource          string  `json:"owner_source"`
	OwnerConfidence      string  `json:"owner_confidence,omitempty"`
	Environment          string  `json:"environment"`

	LastRecordedAt   *time.Time               `json:"last_recorded_at"`
	ResolvedAt       *time.Time               `json:"resolved_at"`
	ResolutionReason finding.ResolutionReason `json:"resolution_reason,omitempty"`

	SuppressionKnown bool               `json:"suppression_known"`
	IsSuppressed     *bool              `json:"is_suppressed,omitempty"`
	ExceptionExpired *bool              `json:"exception_expired,omitempty"`
	Suppression      *SuppressionDetail `json:"suppression,omitempty"`
}

// MarshalJSON keeps the domain finding off the wire.
func (v FindingView) MarshalJSON() ([]byte, error) {
	f := v.Finding
	return json.Marshal(findingWire{
		ID: f.ID, Source: f.Source, Type: f.Type, Severity: string(f.Severity), Title: f.Title,
		Description: f.Description, ResourceType: f.ResourceType, ResourceID: f.ResourceID,
		ResourceName: f.ResourceName, Region: f.Region, CheckID: f.CheckID, Remediation: f.Remediation,
		DetectedAt: f.DetectedAt, FirstDetectedAt: setTime(f.FirstDetectedAt), Metadata: f.Metadata,
		EnrichmentState: f.EnrichmentStateAt(time.Now()), EnrichedAt: setTime(f.EnrichedAt),
		Score: f.Score, ScoreKnown: finding.ScoreKnown(f), ScoreBand: f.ScoreBand, KnownExploited: f.KnownExploited,
		Dependents: f.KnownDependents(), Unused: f.Unused, SafetyClass: f.SafetyClass, FixTarget: f.FixTarget,
		DependentsKnown: f.DependentsKnown(), DependentsLowerBound: f.DependentsLowerBound(),
		MustFixClass: f.MustFixClass, MustFixReason: f.MustFixReasonShown(), PublicAccess: f.PublicAccessShown(),
		OwnerTeam: f.OwnerTeam, OwnerSource: f.OwnerSource, OwnerConfidence: f.OwnerConfidence,
		Environment:    f.Environment,
		LastRecordedAt: setTime(f.LastRecordedAt), ResolvedAt: setTime(f.ResolvedAt),
		ResolutionReason: f.ResolutionReason,
		SuppressionKnown: v.SuppressionKnown, IsSuppressed: v.IsSuppressed,
		ExceptionExpired: v.ExceptionExpired, Suppression: v.Suppression,
	})
}

// setTime is nil for a timestamp that was never set: the zero time or the
// 1970 epoch ClickHouse reads back for an unset DateTime.
func setTime(t time.Time) *time.Time {
	if t.IsZero() || t.Year() <= 2000 {
		return nil
	}
	return &t
}
