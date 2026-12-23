package respond

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// seedRepo is the slice of asset.Repo a seed lookup reads, over a real
// asset.Service, so blastRadiusFor meets the real ResolveID and deletion
// proof. Any other method is not expected here and panics (nil embed).
type seedRepo struct {
	asset.Repo
	assets map[string]asset.Asset
	err    error
}

func (r seedRepo) GetAsset(_ context.Context, id string) (asset.Asset, error) {
	if r.err != nil {
		return asset.Asset{}, r.err
	}
	if a, ok := r.assets[id]; ok {
		return a, nil
	}
	return asset.Asset{}, fmt.Errorf("GetAsset %q: %w", id, asset.ErrNotFound)
}

func (r seedRepo) FindByExactName(context.Context, string, int) ([]asset.Asset, error) {
	return nil, r.err
}

func (r seedRepo) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	var out []asset.Asset
	for _, id := range ids {
		if a, ok := r.assets[id]; ok {
			out = append(out, a)
		}
	}
	return out, nil
}

type deletionProofs map[string]time.Time

func (d deletionProofs) AssetDeletions(_ context.Context, ids []string) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	for _, id := range ids {
		if at, ok := d[id]; ok {
			out[id] = at
		}
	}
	return out, nil
}

// A resource no asset names yet, a proven-deleted resource and a failed read
// each say what they are, through the real asset.Service: never "not in the
// graph yet" for a deleted seed, never a reason for a failed read.
func TestBlastRadiusFor_MissingSeedSaysWhy(t *testing.T) {
	seen := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	gone := asset.Asset{ID: "i-gone", Type: "ec2_instance", LastSeen: seen}
	cases := []struct {
		name       string
		repo       seedRepo
		id         string
		wantReason string
	}{
		{"not an asset yet", seedRepo{assets: map[string]asset.Asset{}}, "i-new", "the resource is not in the graph yet"},
		{"proven deleted", seedRepo{assets: map[string]asset.Asset{gone.ID: gone}}, "i-gone", "the resource was deleted"},
		{"the read failed", seedRepo{err: errors.New("clickhouse: i/o timeout")}, "i-1", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assets := asset.NewService(c.repo).WithDeletionProofs(deletionProofs{"i-gone": seen.Add(time.Hour)})
			br, known := NewReadService(assets, nil, nil).blastRadiusFor(context.Background(), c.id)
			assert.False(t, known)
			assert.Equal(t, c.wantReason, br.UnmeasuredReason)
		})
	}
}
