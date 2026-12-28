package findingctx

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/supersede"
)

// Supersessions reads where a re-keyed finding went and what it replaced.
// supersede.Service implements it.
type Supersessions interface {
	Links(ctx context.Context, id string) (supersede.Links, error)
}

// WithSupersessions wires the supersession read. Without it
// SupersessionKnown is false.
func (s *Service) WithSupersessions(r Supersessions) *Service { s.supersessions = r; return s }

// readSupersession is the finding's supersession links; known is false with
// no reader or on a failed read.
func (s *Service) readSupersession(ctx context.Context, id string) (supersede.Links, bool, error) {
	if s.supersessions == nil {
		return supersede.Links{}, false, nil
	}
	l, err := s.supersessions.Links(ctx, id)
	if err != nil {
		return supersede.Links{}, false, fmt.Errorf("readSupersession: %w", err)
	}
	return l, true, nil
}
