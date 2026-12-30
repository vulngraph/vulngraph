package enrich

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// ImageDeployProvider is the image-starting version of the package walk.
type ImageDeployProvider interface {
	ImageDeploy(ctx context.Context, imageID string) (deployed, exposed, truncated, proven bool, state asset.DeployState, err error)
}

func (s SupplyChainExposure) imageWalk(ctx context.Context, imageID string) (*deployResult, error) {
	res := &deployResult{}
	if m, ok := ctx.Value(deployMemoKey{}).(*deployMemo); ok {
		m.mu.Lock()
		key := "image:" + imageID
		if res = m.entries[key]; res == nil {
			res = &deployResult{}
			m.entries[key] = res
		}
		m.mu.Unlock()
	}
	res.once.Do(func() {
		if res.de, res.err = s.imageDeployExposure(ctx, []asset.Edge{{SrcID: imageID}}); res.err == nil {
			res.state, res.inv, res.proven, res.err = s.deployState(ctx, res.de)
		}
	})
	return res, res.err
}

func (s SupplyChainExposure) ImageDeploy(ctx context.Context, imageID string) (bool, bool, bool, bool, asset.DeployState, error) {
	w, err := s.imageWalk(ctx, imageID)
	if err != nil {
		return false, false, false, false, asset.DeployUnknown, err
	}
	return w.de.deployed, w.de.exposed, w.de.truncated, w.proven, w.state, nil
}
