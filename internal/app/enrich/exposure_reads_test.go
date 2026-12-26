package enrich

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// countingTier is an ExposureTierReader that counts its reads and records the
// row it was given.
type countingTier struct {
	mu    sync.Mutex
	tier  string
	reads int
	rows  []asset.Asset
}

func (c *countingTier) ExposureAssess(_ context.Context, a asset.Asset) (string, asset.ExposureUnknown, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	c.rows = append(c.rows, a)
	return c.tier, "", nil
}

// countingSafety counts the seed row reads.
type countingSafety struct {
	fakeSafetyProvider
	mu   *sync.Mutex
	gets *int
}

func (c countingSafety) Get(ctx context.Context, id string) (asset.Asset, error) {
	c.mu.Lock()
	*c.gets++
	c.mu.Unlock()
	return c.fakeSafetyProvider.Get(ctx, id)
}

// The exposure factor, the reach factor and the routine reason all state the
// public-access verdict. Enrichment reads the exposure tier once per finding,
// over the seed row it already holds, so the verdict adds no asset read: each
// source reading it on its own read the tier (an asset row, its exposure
// edges, the sweep) up to three times a finding and stalled the enrich queue.
func TestEnrich_ReadsTheExposureTierOncePerFinding(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    finding.Finding
		seed asset.Asset
	}{
		// ExposureType and the routine reason both ask.
		{"medium exposure check", albFinding(), asset.Asset{ID: "lb", Type: "load_balancer", LastSeen: time.Now()}},
		// InternetReach at distance 0 and the routine reason both ask.
		{"direct reach", lambdaURLFinding(), asset.Asset{ID: "fn", Type: "lambda_function", LastSeen: time.Now()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tier := &countingTier{tier: asset.PublicAccessPossible}
			gets := 0
			safety := countingSafety{fakeSafetyProvider: fakeSafetyProvider{seed: tc.seed}, mu: &sync.Mutex{}, gets: &gets}
			fw := &fakeFindingWriter{}
			svc := NewService(fw, &fakeSignalRepo{}, []Source{
				ExposureType{Exposure: tier},
				InternetReach{Reach: fakeReach{hops: 0, ok: true}, Exposure: tier},
			}, WithSafetyProvider(safety), WithExposureTier(tier))

			_, err := svc.Enrich(t.Context(), tc.f)
			require.NoError(t, err)
			require.Equal(t, 1, tier.reads, "one exposure tier read per finding")
			require.Equal(t, 1, gets, "the seed row is read once, and the tier reuses it")
			require.Equal(t, tc.seed.ID, tier.rows[0].ID)
			require.Len(t, fw.recorded, 1)
			require.Equal(t, PossibleExposureNoExploitEvidence, fw.recorded[0].MustFixReason)
		})
	}
}
