package aws

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"sync"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// withSweepNotes is withPartialNotes for one sweep over cfg: it also records
// whether every client dials the endpoint the SDK resolves, which is when a
// service's "no such operation" answer is AWS's own (skipNotOffered).
func withSweepNotes(ctx context.Context, cfg map[string]string) (context.Context, *partialNotes) {
	ctx, n := withPartialNotes(ctx)
	awsCfg, err := baseConfig(ctx, cfg)
	n.standardEndpoints = err == nil && !endpointsOverridden(awsCfg)
	return ctx, n
}

// noteNotOffered records that what is not offered in scope (a region): not
// applicable, so it neither leaves the sweep partial nor counts as read. It
// is logged, since a withdrawal no one can see would read as a clean read.
// Outside a sweep it does nothing.
func noteNotOffered(ctx context.Context, scope, what string) {
	n, _ := ctx.Value(partialNotesKey{}).(*partialNotes)
	if n == nil {
		return
	}
	n.mu.Lock()
	n.notOffered[collect.NotOffered{Scope: scope, What: what}] = true
	n.mu.Unlock()
}

// unreadTypes are the asset types a regional task did not read because a
// listing that emits them is not offered where it looked (offeredOrNone).
// The task's other types were read, so its family is still proven complete
// for them (regionalServiceTasks); these keep their last-known rows.
type unreadTypes struct {
	mu    sync.Mutex
	types map[string]bool
}

type unreadTypesKey struct{}

// withUnreadTypes returns ctx for one regional task and the set its
// not-offered listings fill.
func withUnreadTypes(ctx context.Context) (context.Context, *unreadTypes) {
	u := &unreadTypes{types: map[string]bool{}}
	return context.WithValue(ctx, unreadTypesKey{}, u), u
}

// read is types without those not read.
func (u *unreadTypes) read(types []string) []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(types), func(t string) bool { return u.types[t] })
}

// skipNotOffered reports whether a listing's err is the service saying it
// does not implement the listing in scope (unsupportedOperation), on an
// endpoint the SDK resolved itself; if so it records the listing as not
// offered there and the caller goes on without it. Anything else (a denial, a
// throttle, an unreachable endpoint, a custom endpoint, a call outside a
// sweep) is false: the caller's ordinary failure path names it and the sweep
// goes partial.
func skipNotOffered(ctx context.Context, scope, what string, err error) bool {
	n, _ := ctx.Value(partialNotesKey{}).(*partialNotes)
	if n == nil || !n.standardEndpoints || !unsupportedOperation(err) {
		return false
	}
	log.FromContext(ctx).Warn().Err(err).Str("region", scope).Str("service", what).
		Msg("listing not offered in this region (the service does not implement it there); shown as N/A, not read")
	noteNotOffered(ctx, scope, what)
	return true
}

// offeredOrNone is one listing of a multi-listing collector, which emits
// assets of assetType: a listing the region does not offer (skipNotOffered)
// holds nothing there, so the collector goes on with the rest instead of
// failing them all with it. assetType is then not read in the task, so it is
// left out of what the task proves complete.
func offeredOrNone[T any](ctx context.Context, region, what, assetType string, list []T, err error) ([]T, error) {
	if err == nil || !skipNotOffered(ctx, region, what, err) {
		return list, err
	}
	if u, _ := ctx.Value(unreadTypesKey{}).(*unreadTypes); u != nil {
		u.mu.Lock()
		u.types[assetType] = true
		u.mu.Unlock()
	}
	return nil, nil
}

// applyNotOffered puts the noted reads in result, sorted. Called with n.mu
// held (apply).
func (n *partialNotes) applyNotOffered(result *collect.Result) {
	result.NotOffered = slices.SortedFunc(maps.Keys(n.notOffered), func(a, b collect.NotOffered) int {
		return cmp.Or(cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.What, b.What))
	})
}
