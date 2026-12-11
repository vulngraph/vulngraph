package graphstore

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// WorkCapacity is shared with the worker's queues, including graph startup and
// snapshot paths that are not River jobs. Configure it before starting work.
type WorkCapacity interface {
	Run(context.Context, worklimit.Class, func(context.Context) error) error
	CheckHeadroom(context.Context, int64) error
	Status() worklimit.Status
}

func (s *Service) WithWorkCapacity(capacity WorkCapacity) *Service {
	s.capacity = capacity
	return s
}

func (s *Service) runGraphWork(ctx context.Context, work func(context.Context) error) error {
	if s.capacity == nil {
		return work(ctx)
	}
	return s.capacity.Run(ctx, worklimit.Graph, work)
}

func (s *Service) replacementHeadroom(ctx context.Context) error {
	if s.capacity == nil {
		return ctx.Err()
	}
	// The serving engine remains alive. Reserve the replacement engine's
	// memory before opening it; the controller separately leaves a container
	// margin. This is a conservative preflight, not an upper bound on all
	// native memory.
	return s.capacity.CheckHeadroom(ctx, s.replacementBytes)
}
