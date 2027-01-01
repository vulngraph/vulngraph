package enrich

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// pageMemo shares the answers of identical reads between the findings of one
// enrich page (EnrichBatch). A page is ordered by finding id, not resource,
// yet a package with hundreds of CVEs, or a host with hundreds of packages,
// puts many findings on one resource in the same page, and each of them read
// the same asset row, lineage and blast walk again. Within a page those
// answers are the same reads seconds apart; the batch's peer evidence is
// already shared the same way (peerSnapshot).
//
// Only an answer is kept: a value, or a not-found that is the read's answer.
// A failed or cancelled read is not, so every finding that meets one retries
// it under its own context, as it would without the memo. The per-finding
// memos (blastMemo, deployMemo) are unchanged and sit above it.
type pageMemo struct {
	mu      sync.Mutex
	entries map[pageKey]*pageEntry
}

// pageKey names one read: the provider it goes to (a pointer, so two
// providers never share an answer), the operation and its arguments.
type pageKey struct {
	prov any
	op   string
	args string
}

type pageEntry struct {
	once sync.Once
	v    any
	err  error
	kept bool
}

type pageMemoKey struct{}

// withPageMemo starts the memo for one page.
func withPageMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, pageMemoKey{}, &pageMemo{entries: map[pageKey]*pageEntry{}})
}

// pageCached and pageKeep share per-id answers that a caller reads in
// batches: pageCached returns the answer pageKeep recorded for one id on
// this page, and the caller reads only the ids it misses, in one batch. An
// op used here is never read through pageRead, so every entry under it is
// complete when stored.
func pageCached[T any](ctx context.Context, prov any, op, args string) (T, bool) {
	var zero T
	m, _ := ctx.Value(pageMemoKey{}).(*pageMemo)
	if m == nil || prov == nil || reflect.ValueOf(prov).Kind() != reflect.Pointer {
		return zero, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[pageKey{prov: prov, op: op, args: args}]
	if e == nil {
		return zero, false
	}
	v, ok := e.v.(T)
	return v, ok
}

func pageKeep(ctx context.Context, prov any, op, args string, v any) {
	m, _ := ctx.Value(pageMemoKey{}).(*pageMemo)
	if m == nil || prov == nil || reflect.ValueOf(prov).Kind() != reflect.Pointer || ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[pageKey{prov: prov, op: op, args: args}] = &pageEntry{v: v, kept: true}
}

// pageRead answers read from the page's memo, reading it once. keep says
// which errors are answers worth sharing (nil keeps none). Without a memo on
// ctx, or for a provider that is not a pointer, it just reads.
func pageRead[T any](ctx context.Context, prov any, op, args string, keep func(error) bool, read func() (T, error)) (T, error) {
	m, _ := ctx.Value(pageMemoKey{}).(*pageMemo)
	if m == nil || prov == nil || reflect.ValueOf(prov).Kind() != reflect.Pointer {
		return read()
	}
	key := pageKey{prov: prov, op: op, args: args}
	m.mu.Lock()
	e := m.entries[key]
	if e == nil {
		e = &pageEntry{}
		m.entries[key] = e
	}
	m.mu.Unlock()
	ran := false
	e.once.Do(func() {
		ran = true
		v, err := read()
		e.v, e.err = v, err
		e.kept = ctx.Err() == nil && (err == nil || (keep != nil && keep(err)))
		if !e.kept {
			m.mu.Lock()
			delete(m.entries, key)
			m.mu.Unlock()
		}
	})
	if !e.kept && !ran {
		// Someone else's read failed: this caller reads for itself.
		return read()
	}
	return e.v.(T), e.err
}

// pagePrime records v and err as the page's answer to a read no finding has
// made yet, so every finding that makes it reads the answer instead
// (preloadPage). It is pageRead's kept entry, error included; nothing is
// recorded outside a page, for a provider that is not a pointer, or once ctx
// has ended.
func pagePrime[T any](ctx context.Context, prov any, op, args string, v T, err error) {
	m, _ := ctx.Value(pageMemoKey{}).(*pageMemo)
	if m == nil || prov == nil || reflect.ValueOf(prov).Kind() != reflect.Pointer || ctx.Err() != nil {
		return
	}
	key := pageKey{prov: prov, op: op, args: args}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries[key] != nil {
		return
	}
	e := &pageEntry{v: v, err: err, kept: true}
	e.once.Do(func() {})
	m.entries[key] = e
}

// pageIDs is the args of a read over ids, in the order the read is given them.
func pageIDs(head string, ids []string) string {
	return head + "\x00" + strconv.Itoa(len(ids)) + "\x00" + strings.Join(ids, "\x00")
}

func isNotFound(err error) bool { return errors.Is(err, asset.ErrNotFound) }

type edgesRead struct {
	edges     []asset.Edge
	truncated bool
}

// pageLineage is a LineageProvider whose reads are shared within a page.
type pageLineage struct{ LineageProvider }

func (p pageLineage) LineageSources(ctx context.Context, ids []string, edgeType string, limit int) ([]asset.Edge, bool, error) {
	r, err := pageRead(ctx, p.LineageProvider, "lineage_sources", pageIDs(edgeType+"\x00"+strconv.Itoa(limit), ids), nil, func() (edgesRead, error) {
		e, t, err := p.LineageProvider.LineageSources(ctx, ids, edgeType, limit)
		return edgesRead{e, t}, err
	})
	return slices.Clone(r.edges), r.truncated, err
}

func (p pageLineage) LineageTargets(ctx context.Context, ids []string, edgeType string, limit int) ([]asset.Edge, bool, error) {
	r, err := pageRead(ctx, p.LineageProvider, "lineage_targets", pageIDs(edgeType+"\x00"+strconv.Itoa(limit), ids), nil, func() (edgesRead, error) {
		e, t, err := p.LineageProvider.LineageTargets(ctx, ids, edgeType, limit)
		return edgesRead{e, t}, err
	})
	return slices.Clone(r.edges), r.truncated, err
}

func (p pageLineage) AnyConfirmedExposure(ctx context.Context, ids []string) (bool, error) {
	return pageRead(ctx, p.LineageProvider, "any_confirmed_exposure", pageIDs("", ids), nil, func() (bool, error) {
		return p.LineageProvider.AnyConfirmedExposure(ctx, ids)
	})
}

// pageGet is AssetGetter.Get shared within a page; a missing asset is an answer.
func pageGet(ctx context.Context, g AssetGetter, id string) (asset.Asset, error) {
	return pageRead(ctx, g, "get", id, isNotFound, func() (asset.Asset, error) {
		return g.Get(ctx, id)
	})
}

// pageSafety is a FixSafetyProvider whose reads are shared within a page.
type pageSafety struct{ FixSafetyProvider }

func (p pageSafety) Get(ctx context.Context, id string) (asset.Asset, error) {
	return pageGet(ctx, p.FixSafetyProvider, id)
}

func (p pageSafety) EdgesIntoTypes(ctx context.Context, dstID string, edgeTypes []string) ([]asset.Edge, error) {
	r, err := pageRead(ctx, p.FixSafetyProvider, "edges_into_types", pageIDs(dstID, edgeTypes), nil, func() ([]asset.Edge, error) {
		return p.FixSafetyProvider.EdgesIntoTypes(ctx, dstID, edgeTypes)
	})
	return slices.Clone(r), err
}

func (p pageSafety) EdgesOut(ctx context.Context, srcID, edgeType string) ([]asset.Edge, error) {
	r, err := pageRead(ctx, p.FixSafetyProvider, "edges_out", srcID+"\x00"+edgeType, nil, func() ([]asset.Edge, error) {
		return p.FixSafetyProvider.EdgesOut(ctx, srcID, edgeType)
	})
	return slices.Clone(r), err
}

func (p pageSafety) HasExposureEdge(ctx context.Context, id string) (bool, error) {
	return pageRead(ctx, p.FixSafetyProvider, "has_exposure_edge", id, nil, func() (bool, error) {
		return p.FixSafetyProvider.HasExposureEdge(ctx, id)
	})
}

// edgeIDReader is what RunnerLineage and EdgeReader share.
type edgeIDReader interface {
	EdgesInto(ctx context.Context, dstID, edgeType string) ([]asset.Edge, error)
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
}

func pageEdgesInto(ctx context.Context, r edgeIDReader, dstID, edgeType string) ([]asset.Edge, error) {
	out, err := pageRead(ctx, r, "edges_into", dstID+"\x00"+edgeType, nil, func() ([]asset.Edge, error) {
		return r.EdgesInto(ctx, dstID, edgeType)
	})
	return slices.Clone(out), err
}

func pageByIDs(ctx context.Context, r edgeIDReader, ids []string) ([]asset.Asset, error) {
	out, err := pageRead(ctx, r, "by_ids", pageIDs("", ids), nil, func() ([]asset.Asset, error) {
		return r.ByIDs(ctx, ids)
	})
	return slices.Clone(out), err
}

// pageRunners is a RunnerLineage whose reads are shared within a page.
type pageRunners struct{ RunnerLineage }

func (p pageRunners) EdgesInto(ctx context.Context, dstID, edgeType string) ([]asset.Edge, error) {
	return pageEdgesInto(ctx, p.RunnerLineage, dstID, edgeType)
}

func (p pageRunners) ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error) {
	return pageByIDs(ctx, p.RunnerLineage, ids)
}

// LineageSources and LineageTargets share the keys pageLineage uses, so the
// supply-chain walk and runner routing read a package's lineage once a page.
func (p pageRunners) LineageSources(ctx context.Context, ids []string, edgeType string, limit int) ([]asset.Edge, bool, error) {
	r, err := pageRead(ctx, p.RunnerLineage, "lineage_sources", pageIDs(edgeType+"\x00"+strconv.Itoa(limit), ids), nil, func() (edgesRead, error) {
		e, t, err := p.RunnerLineage.LineageSources(ctx, ids, edgeType, limit)
		return edgesRead{e, t}, err
	})
	return slices.Clone(r.edges), r.truncated, err
}

func (p pageRunners) LineageTargets(ctx context.Context, ids []string, edgeType string, limit int) ([]asset.Edge, bool, error) {
	r, err := pageRead(ctx, p.RunnerLineage, "lineage_targets", pageIDs(edgeType+"\x00"+strconv.Itoa(limit), ids), nil, func() (edgesRead, error) {
		e, t, err := p.RunnerLineage.LineageTargets(ctx, ids, edgeType, limit)
		return edgesRead{e, t}, err
	})
	return slices.Clone(r.edges), r.truncated, err
}

func (p pageRunners) EdgesOutBatch(ctx context.Context, srcIDs []string, edgeType string) ([]asset.Edge, error) {
	out, err := pageRead(ctx, p.RunnerLineage, "edges_out_batch", pageIDs(edgeType, srcIDs), nil, func() ([]asset.Edge, error) {
		return p.RunnerLineage.EdgesOutBatch(ctx, srcIDs, edgeType)
	})
	return slices.Clone(out), err
}

// pageEdges is an EdgeReader whose reads are shared within a page.
type pageEdges struct{ EdgeReader }

func (p pageEdges) EdgesInto(ctx context.Context, dstID, edgeType string) ([]asset.Edge, error) {
	return pageEdgesInto(ctx, p.EdgeReader, dstID, edgeType)
}

func (p pageEdges) ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error) {
	return pageByIDs(ctx, p.EdgeReader, ids)
}

// pageOwners is an OwnerResolver whose resolutions are shared within a page.
type pageOwners struct{ OwnerResolver }

func (p pageOwners) ResolveOwner(ctx context.Context, a asset.Asset, tagKeys []string) (asset.Ownership, error) {
	return pageRead(ctx, p.OwnerResolver, "resolve_owner", ownerKey(a, tagKeys), nil, func() (asset.Ownership, error) {
		return p.OwnerResolver.ResolveOwner(ctx, a, tagKeys)
	})
}

// ownerKey is every input asset.Service.ResolveOwner reads from a row: its id
// (the defined_in read), its type, CODEOWNERS, workflow parent and path, tag
// completeness, and owner tags (nil keys mean the defaults). An IAM
// principal's policy documents stay out of the key.
func ownerKey(a asset.Asset, tagKeys []string) string {
	keys := tagKeys
	if keys == nil {
		keys = asset.DefaultOwnerTagKeys
	}
	tags := make([]string, len(keys))
	for i, k := range keys {
		tags[i] = a.Tags[k]
	}
	return fmt.Sprintf("%q\x00%q\x00%q\x00%q\x00%q\x00%q\x00%t\x00%q\x00%q", a.ID, a.Type, a.Metadata[asset.MetaCodeowners], a.Metadata["repo"], a.Metadata["workflow_path"], a.Metadata[asset.MetaTagsUnknown], tagKeys == nil, keys, tags)
}

// pageFleets is a FleetFindingLister whose listings are shared within a page,
// one check at a time; SupplyChainExposure.preloadPage primes the page's.
type pageFleets struct{ FleetFindingLister }

const opOpenByChecks = "open_by_checks"

func checkListingKey(source, check string, metadataKeys []string) string {
	return pageIDs(source+"\x00"+check, metadataKeys)
}

func (p pageFleets) open(ctx context.Context, source, check string, metadataKeys []string) (finding.CheckListing, error) {
	l, err := pageRead(ctx, p.FleetFindingLister, opOpenByChecks, checkListingKey(source, check, metadataKeys), nil, func() (finding.CheckListing, error) {
		listings, err := p.OpenByChecks(ctx, source, []string{check}, metadataKeys)
		return listings[check], err
	})
	l.Members = slices.Clone(l.Members)
	return l, err
}
