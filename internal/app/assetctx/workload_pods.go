package assetctx

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
)

const (
	// podPageSize is the inventory page asked for; the asset list caps a page
	// at 100.
	podPageSize = 100
	// maxPodPages bounds the namespace's pod inventory read for one workload.
	maxPodPages = 10
)

// pods lists the workload's pods by owner identity: it reads the pod inventory
// of the workload's cluster and namespace, page by page, and keeps the pods
// whose owner is this workload. walk is at most maxWorkloadPods of them (by
// id); total is how many the workload owns. A namespace with more pods than
// the page budget reads is an error, never a shorter list.
func (w *workloadReader) pods(ctx context.Context, a asset.Asset) (walk []asset.Asset, total int, err error) {
	ns := a.Metadata["namespace"]
	if ns == "" || a.Region == "" {
		return nil, 0, errors.New("pods: the workload has no cluster or namespace")
	}
	var owned []asset.Asset
	cursor := ""
	for range maxPodPages {
		page, err := w.graph.List(ctx, asset.Filter{
			Type: "k8s_pod", Region: a.Region, Search: "/pod/" + ns + "/", Limit: podPageSize, Cursor: cursor,
		})
		if err != nil {
			return nil, 0, fmt.Errorf("pods: %w", err)
		}
		for _, p := range page {
			if id, ok := checks.WorkloadOwnerID(p); ok && id == a.ID {
				owned = append(owned, p)
			}
		}
		if len(page) < podPageSize {
			sort.Slice(owned, func(i, j int) bool { return owned[i].ID < owned[j].ID })
			if len(owned) > maxWorkloadPods {
				return owned[:maxWorkloadPods], len(owned), nil
			}
			return owned, len(owned), nil
		}
		cursor = asset.EncodeCursor(page[len(page)-1])
	}
	return nil, 0, fmt.Errorf("pods: the namespace has more than %d pods", maxPodPages*podPageSize)
}
