package finding

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// listByIDBatches is List over an exact id set larger than one bounded query
// (dbutil.CHStringBatches: 500 ids or 32 KiB): each batch runs the same page
// query, filter, sort and cursor seek, and the pages merge in the query's
// order before the limit cuts them. Every batch applies the cursor, so the
// first limit rows after it are among the batches' first limit rows: the
// merged page and its next cursor are the ones a single query would give.
func (r *CHRepo) listByIDBatches(ctx context.Context, f Filter) ([]Finding, error) {
	batches, err := dbutil.CHStringBatches(f.IDIn)
	if err != nil {
		return nil, fmt.Errorf("listByIDBatches: %w", err)
	}
	var out []Finding
	for _, batch := range batches {
		fb := f
		fb.IDIn = batch
		page, err := r.listPage(ctx, fb)
		if err != nil {
			return nil, fmt.Errorf("listByIDBatches: %w", err)
		}
		out = append(out, page...)
	}
	slices.SortStableFunc(out, listOrder(f))
	return out[:min(len(out), effectiveLimit(f.Limit))], nil
}

// listOrder is the page query's ORDER BY (listKeyProjectionQuery) in Go: the
// sort column, then id, both in the sort's direction.
func listOrder(f Filter) func(a, b Finding) int {
	key := func(x Finding) int64 { return x.DetectedAt.UnixNano() }
	desc := true
	switch {
	case f.SortByScore:
		key = func(x Finding) int64 { return int64(x.Score) }
	case f.StaleFirst:
		key, desc = func(x Finding) int64 { return x.EnrichedAt.UnixNano() }, false
	case f.OldestFirst:
		desc = false
	case f.NewestFirstSeen:
		key = func(x Finding) int64 { return firstDetectedAt(x).UnixNano() }
	}
	return func(a, b Finding) int {
		c := cmp.Or(cmp.Compare(key(a), key(b)), cmp.Compare(a.ID, b.ID))
		if desc {
			return -c
		}
		return c
	}
}

// needsIDBatches reports whether f's exact id set is over one bounded query.
func needsIDBatches(f Filter) bool {
	batches, err := dbutil.CHStringBatches(f.IDIn)
	return err != nil || len(batches) > 1
}
