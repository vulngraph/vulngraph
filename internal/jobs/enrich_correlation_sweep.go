package jobs

import (
	"context"
	"fmt"
	"sync/atomic"
)

// stickyCorrelation remembers the last correlation state a marker read
// answered. The enrichment fingerprint hashes that state, so a transient read
// error during an outage must not flip every fingerprint back to "current" and
// then forward again (re-scoring the estate twice): an unreadable marker
// answers the last state read. Before any successful read it is still an
// error, which the fingerprint treats as no change.
type stickyCorrelation struct {
	src     CorrelationSweep
	known   atomic.Bool
	current atomic.Bool
}

func (s *stickyCorrelation) CorrelationCurrent(ctx context.Context) (bool, error) {
	current, err := s.src.CorrelationCurrent(ctx)
	if err != nil {
		if s.known.Load() {
			return s.current.Load(), nil
		}
		return false, fmt.Errorf("stickyCorrelation: %w", err)
	}
	s.current.Store(current)
	s.known.Store(true)
	return current, nil
}
