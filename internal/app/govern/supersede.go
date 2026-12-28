package govern

import (
	"context"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Supersessions says which findings were superseded by a re-keyed one (a
// package whose distro release joined its purl, ADR 057) whose human state
// was carried to it. supersede.Service implements it.
type Supersessions interface {
	SupersededOf(ctx context.Context, ids []string) (map[string]bool, error)
}

// WithSupersessions drops a superseded finding's pending decision from the
// queue: its successor carries the decision and asks the same question, so
// the old card would ask it twice. Without it both stay.
func (s *Service) WithSupersessions(r Supersessions) *Service { s.supersessions = r; return s }

// supersededOf is the ids a carried successor replaces. A failed read hides
// nothing: a duplicate card is recoverable, a missing one is not.
func (s *Service) supersededOf(ctx context.Context, ids []string) map[string]bool {
	if s.supersessions == nil {
		return nil
	}
	out, err := s.supersessions.SupersededOf(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("govern: supersessions unreadable; superseded decisions stay in the queue")
		return nil
	}
	return out
}
