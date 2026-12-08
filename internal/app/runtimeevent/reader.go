package runtimeevent

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Summaries reads the stored samples. *CHRepo implements it.
type Summaries interface {
	ForAsset(ctx context.Context, assetID string, since time.Time) (SummaryPage, error)
	ForPod(ctx context.Context, podAssetID, ownerAssetID, namespace, pod string, since time.Time) (SummaryPage, error)
	Unmatched(ctx context.Context, cluster string, since time.Time) (SummaryPage, error)
}

// AssetGetter finds one asset by id. asset.Service implements it.
type AssetGetter interface {
	Get(ctx context.Context, id string) (asset.Asset, error)
}

// Expectations reads the expected marks on a set of assets. *ExpectationPGRepo
// implements it.
type Expectations interface {
	ForAssets(ctx context.Context, assetIDs []string) ([]Expectation, error)
}

// Reader answers what the sensors reported for an asset over Retention.
type Reader struct {
	store   Summaries
	assets  AssetGetter
	expects Expectations // nil => expected marks unknown
	now     func() time.Time
}

func NewReader(store Summaries, assets AssetGetter) *Reader {
	return &Reader{store: store, assets: assets, now: time.Now}
}

// WithExpectations wires the expected-mark read. Without it every page reports
// ExpectationsKnown=false.
func (r *Reader) WithExpectations(e Expectations) *Reader {
	r.expects = e
	return r
}

// ForAsset summarises the asset's events per (source, rule). A pod finds the
// events stored against its owner workload as well as its own, narrowed to this
// pod by name, because ingest attaches an event to the owner whenever the owner
// is in the inventory.
//
// Each rule carries the expected mark set on the asset, or on its owner for a
// pod, and rules a person confirmed expected come after all others.
func (r *Reader) ForAsset(ctx context.Context, a asset.Asset) (SummaryPage, error) {
	since := r.now().Add(-Retention)
	if a.Type != "k8s_pod" {
		out, err := r.store.ForAsset(ctx, a.ID, since)
		if err != nil {
			return SummaryPage{}, fmt.Errorf("ForAsset: %w", err)
		}
		return r.withExpectations(ctx, out, a.ID), nil
	}
	owner, ok := checks.WorkloadOwnerID(a)
	if !ok {
		owner = a.ID
	}
	out, err := r.store.ForPod(ctx, a.ID, owner, a.Metadata["namespace"], a.Name, since)
	if err != nil {
		return SummaryPage{}, fmt.Errorf("ForAsset: %w", err)
	}
	return r.withExpectations(ctx, out, a.ID, owner), nil
}

// withExpectations attaches marks to the page. assetIDs are the assets a mark
// may sit on, the asset itself first: its own mark wins over its owner's. A
// failed read leaves the page without marks and ExpectationsKnown false.
func (r *Reader) withExpectations(ctx context.Context, page SummaryPage, assetIDs ...string) SummaryPage {
	if r.expects == nil {
		return page
	}
	marks, err := r.expects.ForAssets(ctx, slices.Compact(slices.Clone(assetIDs)))
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetIDs[0]).Msg("runtimeevent: expected marks read failed; expectations_known=false")
		return page
	}
	type key struct{ source, rule string }
	best := make(map[key]Expectation, len(marks))
	for _, m := range marks {
		k := key{m.Source, m.Rule}
		if cur, ok := best[k]; !ok || slices.Index(assetIDs, m.AssetID) < slices.Index(assetIDs, cur.AssetID) {
			best[k] = m
		}
	}
	now := r.now()
	for i := range page.Rules {
		if m, ok := best[key{page.Rules[i].Source, page.Rules[i].Rule}]; ok {
			m.Lapsed = !now.Before(m.ExpiresAt)
			page.Rules[i].Expected = &m
		}
	}
	slices.SortStableFunc(page.Rules, func(a, b RuleSummary) int {
		return boolRank(a.Expected != nil && a.Expected.Counts()) - boolRank(b.Expected != nil && b.Expected.Counts())
	})
	page.ExpectationsKnown = true
	return page
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ForAssetID is ForAsset for an asset named by id; an unknown id is
// asset.ErrNotFound.
func (r *Reader) ForAssetID(ctx context.Context, id string) (SummaryPage, error) {
	a, err := r.assets.Get(ctx, id)
	if err != nil {
		return SummaryPage{}, fmt.Errorf("ForAssetID: %w", err)
	}
	return r.ForAsset(ctx, a)
}

// Unmatched summarises the cluster's events that matched no asset over Retention.
func (r *Reader) Unmatched(ctx context.Context, cluster string) (SummaryPage, error) {
	out, err := r.store.Unmatched(ctx, cluster, r.now().Add(-Retention))
	if err != nil {
		return SummaryPage{}, fmt.Errorf("Unmatched: %w", err)
	}
	return out, nil
}
