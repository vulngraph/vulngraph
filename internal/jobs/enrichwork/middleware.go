package enrichwork

import (
	"context"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

type repoContextKey struct{}

// Middleware shares durable admission with all worker producers. It does not
// acquire a capacity permit or alter the work's cancellation/deadline.
type Middleware struct {
	river.MiddlewareDefaults
	Repo *Repo
}

func (m *Middleware) Work(ctx context.Context, _ *rivertype.JobRow, inner func(context.Context) error) error {
	return inner(context.WithValue(ctx, repoContextKey{}, m.Repo))
}
func FromContext(ctx context.Context) *Repo {
	repo, _ := ctx.Value(repoContextKey{}).(*Repo)
	return repo
}
