package correctness

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
)

// memoSources wraps the reads one re-check run repeats, so a subject read by
// several cases, and the connector records, are read once per run.
func memoSources(src Sources) Sources {
	if src.Findings != nil {
		src.Findings = &memoFindings{inner: src.Findings, m: map[string]*memoEntry[findingctx.FindingContext]{}}
	}
	if src.Assets != nil {
		src.Assets = &memoAssets{AssetReader: src.Assets,
			inv: map[string]*memoEntry[asset.Asset]{}, blast: map[string]*memoEntry[asset.BlastRadius]{}}
	}
	if src.Connectors != nil {
		src.Connectors = &memoConnectors{inner: src.Connectors,
			list: map[string]*memoEntry[[]connector.Connector]{}, accounts: map[string]*memoEntry[map[string]string]{}}
	}
	return src
}

type memoEntry[T any] struct {
	once sync.Once
	v    T
	err  error
}

// memoTries bounds how often a read cut off by its caller's context is
// retried under the next caller's.
const memoTries = 3

// memoGet runs read once per key; concurrent callers of one key wait for it.
// A read that ended in its caller's cancellation or deadline is not kept: it
// measured nothing about the subject, so the next caller reads again under its
// own context.
func memoGet[T any](ctx context.Context, mu *sync.Mutex, m map[string]*memoEntry[T], key string,
	read func(context.Context) (T, error)) (T, error) {
	var e *memoEntry[T]
	for range memoTries {
		mu.Lock()
		var ok bool
		if e, ok = m[key]; !ok {
			e = &memoEntry[T]{}
			m[key] = e
		}
		mu.Unlock()
		e.once.Do(func() { e.v, e.err = read(ctx) })
		if !errors.Is(e.err, context.Canceled) && !errors.Is(e.err, context.DeadlineExceeded) {
			return e.v, e.err
		}
		mu.Lock()
		if m[key] == e {
			delete(m, key)
		}
		mu.Unlock()
		if ctx.Err() != nil {
			break
		}
	}
	return e.v, e.err
}

type memoFindings struct {
	inner FindingContextReader
	mu    sync.Mutex
	m     map[string]*memoEntry[findingctx.FindingContext]
}

func (f *memoFindings) Context(ctx context.Context, id string) (findingctx.FindingContext, error) {
	return memoGet(ctx, &f.mu, f.m, id, func(ctx context.Context) (findingctx.FindingContext, error) { return f.inner.Context(ctx, id) })
}

type memoAssets struct {
	AssetReader
	mu    sync.Mutex
	inv   map[string]*memoEntry[asset.Asset]
	blast map[string]*memoEntry[asset.BlastRadius]
}

func (a *memoAssets) GetInventory(ctx context.Context, id string) (asset.Asset, error) {
	return memoGet(ctx, &a.mu, a.inv, id, func(ctx context.Context) (asset.Asset, error) { return a.AssetReader.GetInventory(ctx, id) })
}

func (a *memoAssets) BlastRadius(ctx context.Context, id string, depth int) (asset.BlastRadius, error) {
	return memoGet(ctx, &a.mu, a.blast, fmt.Sprintf("%s\x00%d", id, depth), func(ctx context.Context) (asset.BlastRadius, error) {
		return a.AssetReader.BlastRadius(ctx, id, depth)
	})
}

type memoConnectors struct {
	inner    ConnectorReader
	mu       sync.Mutex
	list     map[string]*memoEntry[[]connector.Connector]
	accounts map[string]*memoEntry[map[string]string]
}

func (c *memoConnectors) List(ctx context.Context, enabledOnly bool) ([]connector.Connector, error) {
	return memoGet(ctx, &c.mu, c.list, fmt.Sprint(enabledOnly), func(ctx context.Context) ([]connector.Connector, error) {
		return c.inner.List(ctx, enabledOnly)
	})
}

func (c *memoConnectors) AccountsByConnector(ctx context.Context) (map[string]string, error) {
	return memoGet(ctx, &c.mu, c.accounts, "", c.inner.AccountsByConnector)
}
