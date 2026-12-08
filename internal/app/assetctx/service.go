package assetctx

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Dependencies (consumer-defined interfaces, satisfied by the real services).
type (
	// BlastReader walks the blast radius. asset.Service implements it.
	BlastReader interface {
		BlastRadius(ctx context.Context, seedID string, maxDepth int) (asset.BlastRadius, error)
	}
	// FindingLister lists findings. finding.Service implements it.
	FindingLister interface {
		List(ctx context.Context, f finding.Filter) ([]finding.Finding, error)
	}
	// Suppressions reads the suppressions of a set of findings, expired ones
	// included, and judges expiry on the service clock. suppress.Service
	// implements it.
	Suppressions interface {
		ByFindingIDs(ctx context.Context, findingIDs []string) ([]suppress.Suppression, error)
		ExpiredNow(sup suppress.Suppression) bool
	}
	// Notes reads a subject's unexpired notes. note.Service implements it.
	Notes interface {
		ForSubject(ctx context.Context, kind, subjectID string) ([]note.Note, error)
	}
)

// Service assembles asset context.
type Service struct {
	assets       BlastReader
	findings     FindingLister
	suppressions Suppressions // nil => suppression standing unknown
	notes        Notes        // nil => notes unknown
}

func NewService(assets BlastReader, findings FindingLister) *Service {
	return &Service{assets: assets, findings: findings}
}

// WithSuppressions wires the suppression read. Without it every finding
// reports suppression_known=false.
func (s *Service) WithSuppressions(sp Suppressions) *Service {
	s.suppressions = sp
	return s
}

// WithNotes wires the notes read. Without it every investigation reports
// notes_known=false.
func (s *Service) WithNotes(n Notes) *Service {
	s.notes = n
	return s
}

// Annotate attaches each finding's suppression standing. A failed suppression
// read leaves every row with suppression_known=false rather than failing the
// list or reading as "nothing is suppressed".
func (s *Service) Annotate(ctx context.Context, fs []finding.Finding) []FindingView {
	views, _ := s.annotate(ctx, fs)
	return views
}

func (s *Service) annotate(ctx context.Context, fs []finding.Finding) ([]FindingView, bool) {
	rows, known := s.standings(ctx, fs)
	if !known {
		return Unmeasured(fs), false
	}
	out := make([]FindingView, len(fs))
	for i, f := range fs {
		suppressed, expired := false, false
		out[i] = FindingView{Finding: f, SuppressionKnown: true}
		if row, ok := rows[f.ID]; ok {
			expired = s.suppressions.ExpiredNow(row)
			suppressed = !expired
			out[i].Suppression = &SuppressionDetail{Reason: row.Reason, SuppressedBy: row.SuppressedBy, ExpiresAt: row.ExpiresAt}
		}
		out[i].IsSuppressed, out[i].ExceptionExpired = &suppressed, &expired
	}
	return out, true
}

// Unmeasured wraps findings whose suppression standing could not be read:
// suppression_known=false and no flag asserted.
func Unmeasured(fs []finding.Finding) []FindingView {
	out := make([]FindingView, len(fs))
	for i, f := range fs {
		out[i] = FindingView{Finding: f}
	}
	return out
}

// standings reads the suppression rows by finding id. known is false when no
// source is wired or the read failed.
func (s *Service) standings(ctx context.Context, fs []finding.Finding) (map[string]suppress.Suppression, bool) {
	if s.suppressions == nil {
		return nil, false
	}
	if len(fs) == 0 {
		return map[string]suppress.Suppression{}, true
	}
	ids := make([]string, len(fs))
	for i, f := range fs {
		ids[i] = f.ID
	}
	list, err := s.suppressions.ByFindingIDs(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("assetctx: suppression read failed; suppression_known=false")
		return nil, false
	}
	rows := make(map[string]suppress.Suppression, len(list))
	for _, row := range list {
		rows[row.FindingID] = row
	}
	return rows, true
}

// Investigate assembles the context for a resolved asset. A section whose read
// failed is reported known=false with no value: an empty finding list, a zero
// reach or an unflagged finding from a failed read would read as "nothing
// wrong here".
func (s *Service) Investigate(ctx context.Context, a asset.Asset, m alertctx.Match, maxBR int) map[string]any {
	out := map[string]any{
		"asset":      a,
		"resolution": map[string]any{"match_type": m.MatchType, "confidence": m.Confidence},
	}

	findingsPart := "findings unavailable"
	raw, atLeast, findingsErr := s.assetFindings(ctx, a)
	if findingsErr != nil {
		log.FromContext(ctx).Warn().Err(findingsErr).Str("asset_id", a.ID).Msg("assetctx: investigate findings unavailable")
		out["findings_known"], out["findings_reason"] = false, "the findings read failed"
	} else {
		views, suppressionKnown := s.annotate(ctx, raw)
		var critCount, kevCount, suppressedCount, expiredCount int
		for _, v := range views {
			if v.Severity == finding.SeverityCritical {
				critCount++
			}
			if v.KnownExploited {
				kevCount++
			}
			if v.IsSuppressed != nil && *v.IsSuppressed {
				suppressedCount++
			}
			if v.ExceptionExpired != nil && *v.ExceptionExpired {
				expiredCount++
			}
		}
		out["findings"], out["findings_known"] = views, true
		out["suppression_known"] = suppressionKnown
		lowerBound := ""
		if atLeast {
			out["findings_count_at_least"] = true
			lowerBound = "at least "
		}
		findingsPart = fmt.Sprintf("%s%d findings (%d critical, %d KEV", lowerBound, len(views), critCount, kevCount)
		if suppressionKnown {
			findingsPart += fmt.Sprintf(", %d suppressed, %d expired exceptions", suppressedCount, expiredCount)
		} else {
			out["suppression_reason"] = "the suppression read failed; no finding's suppression standing is asserted"
		}
		findingsPart += ")"
	}

	s.addNotes(ctx, out, a.ID)

	blastPart := "blast radius unavailable"
	br, err := s.assets.BlastRadius(ctx, a.ID, 3)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: investigate blast radius unavailable")
		out["blast_radius_known"], out["blast_radius_reason"] = false, "the blast-radius walk failed"
	} else {
		reachable := ReachableFrom(br, a.ID)
		brAssets := reachable
		if maxBR > 0 && len(brAssets) > maxBR {
			brAssets = brAssets[:maxBR]
		}
		out["blast_radius_known"] = true
		out["blast_radius_count"] = len(reachable)
		out["blast_radius_truncated"] = br.Truncated
		out["blast_radius_assets"] = brAssets
		out["blast_radius_edges"] = br.Edges
		atLeast := ""
		if br.Truncated {
			atLeast = "at least "
		}
		blastPart = fmt.Sprintf("blast radius reaches %s%d assets", atLeast, len(reachable))
	}

	out["investigation_summary"] = fmt.Sprintf("%s %s (risk score %d/100) — %s, %s",
		a.Type, a.Name, a.RiskScore, findingsPart, blastPart)
	return out
}

// addNotes sets the asset's notes on the bundle. A failed or unwired read is
// notes_known=false with no notes key: an empty list would read as "nobody
// has said anything about this asset". Notes are context only and never
// enter the summary or any count.
func (s *Service) addNotes(ctx context.Context, out map[string]any, assetID string) {
	out["notes_known"] = false
	if s.notes == nil {
		return
	}
	notes, err := s.notes.ForSubject(ctx, note.SubjectAsset, assetID)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetID).Msg("assetctx: notes read failed; notes_known=false")
		out["notes_reason"] = "the notes read failed"
		return
	}
	out["notes"], out["notes_known"] = note.Views(notes), true
}

// ReachableFrom is the blast radius without its seed: the walk returns the
// seed itself among its assets, and an asset is not part of its own blast
// radius.
func ReachableFrom(br asset.BlastRadius, seedID string) []asset.Asset {
	out := make([]asset.Asset, 0, len(br.Assets))
	for _, a := range br.Assets {
		if a.ID != seedID {
			out = append(out, a)
		}
	}
	return out
}
