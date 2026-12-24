// Package concurrent runs a fixed handful of independent reads at once.
package concurrent

import (
	"context"
	"fmt"

	"golang.org/x/sync/errgroup"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Reads runs independent reads at once and returns the first error, canceling
// the rest: for a caller whose every read is required, one failed read fails
// the call, as it would when they ran one after another. A panicking read is
// logged and fails the call rather than the process. The fan-out is the
// handful of reads passed, never data-sized: pass a bounded set.
func Reads(ctx context.Context, reads ...func(context.Context) error) error {
	g, gctx := errgroup.WithContext(ctx)
	for _, read := range reads {
		g.Go(func() (err error) {
			defer func() {
				if p := recover(); p != nil {
					log.FromContext(gctx).Error().Any("panic", p).Msg("concurrent read panicked")
					err = fmt.Errorf("read panicked: %v", p)
				}
			}()
			return read(gctx)
		})
	}
	if err := g.Wait(); err != nil {
		return fmt.Errorf("concurrent.Reads: %w", err)
	}
	return nil
}
