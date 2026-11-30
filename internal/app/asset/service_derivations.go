package asset

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

type derivationRepo interface {
	BeginDerivedUpdate(context.Context) (time.Time, error)
	PublishFindingRisk(context.Context, time.Time, map[string]uint8) error
	WriteAnnotations(context.Context, time.Time, []Annotation) error
}

func (s *Service) BeginDerivedUpdate(ctx context.Context) (time.Time, error) {
	r, ok := s.repo.(derivationRepo)
	if !ok {
		return time.Time{}, fmt.Errorf("BeginDerivedUpdate: repository does not support derived state")
	}
	return r.BeginDerivedUpdate(ctx)
}

// PublishFindingRisk makes scores the active finding-risk generation, unless it
// already is.
//
// A generation identical to the active one is not rewritten. Skipping is only
// sound with the ordering the marker enforces, because readers take the
// generation with the highest source version and a skipped publication writes
// none:
//   - it skips only when no other publication is in flight, so an older run
//     that began earlier cannot commit after the skip and become active;
//   - an older run that begins AFTER the skip is refused (Superseded): the
//     skip acknowledged a newer source version than the one it computed from;
//   - a run that died after committing leaves its intent open, so the next run
//     publishes in full rather than trusting a digest ClickHouse has moved past.
//
// Without a marker every generation is written, as before.
func (s *Service) PublishFindingRisk(ctx context.Context, version time.Time, scores map[string]uint8) error {
	r, ok := s.repo.(derivationRepo)
	if !ok {
		return fmt.Errorf("PublishFindingRisk: repository does not support derived state")
	}
	if s.loadSet == nil {
		return r.PublishFindingRisk(ctx, version, scores)
	}
	if version.IsZero() {
		return fmt.Errorf("PublishFindingRisk: missing source version")
	}
	_, hexDigest := findingRiskRows(scores)
	digest := []byte(hexDigest)
	w, err := s.loadSet.Begin(ctx, findingRiskLoadSet, digest, uint64(version.UnixNano()))
	if err != nil {
		return fmt.Errorf("PublishFindingRisk: load-set marker: %w", err)
	}
	if w.Superseded {
		return nil
	}
	if w.Restamp {
		// The marker says the active generation is this one. Believe it only if
		// ClickHouse agrees: after a restore or a lost table the stored digest
		// would otherwise suppress every publication of the same scores.
		if s.activeFindingRiskIs(ctx, hexDigest) {
			if err := s.endLoadSetWrite(ctx, w, digest); err != nil {
				return fmt.Errorf("PublishFindingRisk: %w", err)
			}
			return nil
		}
		// A nil digest can never restamp, so this records the intent.
		if w, err = s.loadSet.Begin(ctx, findingRiskLoadSet, nil, uint64(version.UnixNano())); err != nil {
			return fmt.Errorf("PublishFindingRisk: load-set marker: %w", err)
		}
		if w.Superseded {
			return nil
		}
	}
	publishErr := r.PublishFindingRisk(ctx, version, scores)
	if publishErr != nil {
		// The commit marker may or may not have landed.
		digest = nil
	}
	if err := errors.Join(publishErr, s.endLoadSetWrite(ctx, w, digest)); err != nil {
		return fmt.Errorf("PublishFindingRisk: %w", err)
	}
	return nil
}

// activeFindingRiskIs reports whether ClickHouse resolves readers to the
// generation with this digest. An unreadable or unsupported answer is false:
// unknown is not "already published".
func (s *Service) activeFindingRiskIs(ctx context.Context, digest string) bool {
	r, ok := s.repo.(interface {
		ActiveFindingRiskDigest(context.Context) (string, error)
	})
	if !ok {
		return false
	}
	active, err := r.ActiveFindingRiskDigest(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("finding risk: active generation unreadable — publishing in full")
		return false
	}
	return active == digest
}

func (s *Service) WriteAnnotations(ctx context.Context, version time.Time, annotations []Annotation) error {
	r, ok := s.repo.(derivationRepo)
	if !ok {
		return fmt.Errorf("WriteAnnotations: repository does not support derived state")
	}
	if len(annotations) == 0 {
		return r.WriteAnnotations(ctx, version, annotations)
	}
	return s.markedWrite(ctx, nil, nil, annotations, func() error { return r.WriteAnnotations(ctx, version, annotations) })
}
