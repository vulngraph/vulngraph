package runtimeevent

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// ReadWindow is how far back the surfaces that show events look.
const ReadWindow = 7 * 24 * time.Hour

// Summaries reads the stored samples. *CHRepo implements it.
type Summaries interface {
	ForAsset(ctx context.Context, assetID string, since time.Time) ([]RuleSummary, error)
	ForPod(ctx context.Context, podAssetID, ownerAssetID, namespace, pod string, since time.Time) ([]RuleSummary, error)
	Unmatched(ctx context.Context, cluster string, since time.Time) ([]RuleSummary, error)
}

// AssetGetter finds one asset by id. asset.Service implements it.
type AssetGetter interface {
	Get(ctx context.Context, id string) (asset.Asset, error)
}

// Reader answers what the sensors reported for an asset over ReadWindow.
type Reader struct {
	store  Summaries
	assets AssetGetter
	now    func() time.Time
}

func NewReader(store Summaries, assets AssetGetter) *Reader {
	return &Reader{store: store, assets: assets, now: time.Now}
}

// ForAsset summarises the asset's events per (source, rule). A pod finds the
// events stored against its owner workload as well as its own, narrowed to this
// pod by name, because ingest attaches an event to the owner whenever the owner
// is in the inventory.
func (r *Reader) ForAsset(ctx context.Context, a asset.Asset) ([]RuleSummary, error) {
	since := r.now().Add(-ReadWindow)
	if a.Type != "k8s_pod" {
		out, err := r.store.ForAsset(ctx, a.ID, since)
		if err != nil {
			return nil, fmt.Errorf("ForAsset: %w", err)
		}
		return out, nil
	}
	owner, ok := checks.WorkloadOwnerID(a)
	if !ok {
		owner = a.ID
	}
	out, err := r.store.ForPod(ctx, a.ID, owner, a.Metadata["namespace"], a.Name, since)
	if err != nil {
		return nil, fmt.Errorf("ForAsset: %w", err)
	}
	return out, nil
}

// ForAssetID is ForAsset for an asset named by id; an unknown id is
// asset.ErrNotFound.
func (r *Reader) ForAssetID(ctx context.Context, id string) ([]RuleSummary, error) {
	a, err := r.assets.Get(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("ForAssetID: %w", err)
	}
	return r.ForAsset(ctx, a)
}

// Unmatched summarises the cluster's events that matched no asset over ReadWindow.
func (r *Reader) Unmatched(ctx context.Context, cluster string) ([]RuleSummary, error) {
	out, err := r.store.Unmatched(ctx, cluster, r.now().Add(-ReadWindow))
	if err != nil {
		return nil, fmt.Errorf("Unmatched: %w", err)
	}
	return out, nil
}
