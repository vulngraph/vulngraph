package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/intel/epss"
	"github.com/vulngraph/vulngraph/internal/jobs"
)

type noReads struct {
	respond.BlastRadiusProvider
	respond.Peers
	findingReadAssets
	respond.FactorsReader
}

func cveContext(t *testing.T, scorer respond.EPSSScorer) *respond.CVEContext {
	t.Helper()
	n := noReads{}
	svc := newFindingReadService(n, n, n, n, scorer, nil)
	pack, err := svc.Context(context.Background(), finding.Finding{ID: "f1", CheckID: "CVE-2024-1"})
	require.NoError(t, err)
	require.NotNil(t, pack.CVE)
	return pack.CVE
}

func TestServeFindingReadService_EPSSWiredWhenProviderExists(t *testing.T) {
	cache := epss.NewCache()
	cache.Set(epss.NewCatalog(map[string]float64{"CVE-2024-1": 1.0}))

	cve := cveContext(t, cache)

	require.True(t, cve.EPSSKnown)
	require.InDelta(t, 1.0, cve.EPSS, 1e-9)
}

func TestServeFindingReadService_EPSSUnknownWithoutAUsableProvider(t *testing.T) {
	require.False(t, cveContext(t, nil).EPSSKnown, "no provider")
	require.False(t, cveContext(t, epss.NewCache()).EPSSKnown, "catalog not loaded yet")
}

func TestServeEPSS_NilWhenFeedOff(t *testing.T) {
	require.Nil(t, serveEPSS(t.Context(), jobs.Feeds{}))
}

// fetchOnce stops the refresh loop after its first download.
type fetchOnce struct {
	cat    *epss.Catalog
	err    error
	cancel func()
}

func (f fetchOnce) Fetch(context.Context) (*epss.Catalog, error) {
	f.cancel()
	return f.cat, f.err
}

func TestRefreshEPSS_LoadsCacheOnlyOnSuccess(t *testing.T) {
	tests := []struct {
		name       string
		fetcher    fetchOnce
		wantLoaded bool
	}{
		{"download succeeds", fetchOnce{cat: epss.NewCatalog(map[string]float64{"CVE-2024-1": 0.5})}, true},
		{"download fails", fetchOnce{err: errors.New("offline")}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cache := epss.NewCache()
			ctx, cancel := context.WithCancel(t.Context())
			tc.fetcher.cancel = cancel
			refreshEPSS(ctx, tc.fetcher, cache)
			require.Equal(t, tc.wantLoaded, cache.Loaded())
		})
	}
}
