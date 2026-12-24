package compliance

import (
	"context"
	"fmt"

	"golang.org/x/sync/errgroup"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// readConcurrently runs independent reads at once and returns the first
// error, canceling the rest: every read the rollup takes is required, so one
// failed read fails the call, as it did when they ran one after another. A
// panicking read is logged and fails the call rather than the serve pod. The
// fan-out is the fixed handful of reads passed, never data-sized.
func readConcurrently(ctx context.Context, reads ...func(context.Context) error) error {
	g, gctx := errgroup.WithContext(ctx)
	for _, read := range reads {
		g.Go(func() (err error) {
			defer func() {
				if p := recover(); p != nil {
					log.FromContext(gctx).Error().Any("panic", p).Msg("compliance: read panicked")
					err = fmt.Errorf("read panicked: %v", p)
				}
			}()
			return read(gctx)
		})
	}
	if err := g.Wait(); err != nil {
		return fmt.Errorf("readConcurrently: %w", err)
	}
	return nil
}
