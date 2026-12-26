package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/intel/epss"
)

// flakyEPSS fails its first fails downloads, then serves cat.
type flakyEPSS struct {
	fails int64
	calls atomic.Int64
	cat   *epss.Catalog
}

func (f *flakyEPSS) Fetch(context.Context) (*epss.Catalog, error) {
	if f.calls.Add(1) <= f.fails {
		return nil, errors.New("feed unreachable")
	}
	return f.cat, nil
}

func evaluateEPSS(t *testing.T, cache *epss.Cache) (enrich.Factor, bool, error) {
	t.Helper()
	return enrich.EPSS{Scores: cache}.Evaluate(t.Context(), finding.Finding{ID: "f1", CheckID: "CVE-2024-1"})
}

// A booted worker's enrichment reads a loaded catalog without waiting for the
// refresh_epss River job: in production that job's boot run never reached
// the new worker, and every CVE finding was scored with EPSS unmeasured.
func TestWorkerEPSS_BootedWorkerEnrichSeesLoadedCatalog(t *testing.T) {
	fetcher := &flakyEPSS{cat: epss.NewCatalog(map[string]float64{"CVE-2024-1": 0.6})}
	cache := workerEPSS(t.Context(), fetcher)

	require.Eventually(t, cache.Loaded, 5*time.Second, 5*time.Millisecond)
	factor, applied, err := evaluateEPSS(t, cache)
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, 15, factor.Points)
}

// Until a download lands, and with the feed off, the source reports unknown,
// never a low score.
func TestWorkerEPSS_UnknownUntilTheCatalogLoads(t *testing.T) {
	_, _, err := evaluateEPSS(t, workerEPSS(t.Context(), nil))
	require.ErrorIs(t, err, enrich.ErrSourceNotReady, "feed off")

	ctx, cancel := context.WithCancel(t.Context())
	cache := epss.NewCache()
	down := &flakyEPSS{fails: 1 << 30}
	done := make(chan struct{})
	go func() { loadEPSS(ctx, down, cache, time.Millisecond); close(done) }()
	require.Eventually(t, func() bool { return down.calls.Load() >= 3 }, 5*time.Second, time.Millisecond, "a failed download is retried")
	cancel()
	<-done
	_, _, err = evaluateEPSS(t, cache)
	require.ErrorIs(t, err, enrich.ErrSourceNotReady, "feed down")
}

func TestLoadEPSS_RetriesThenStopsOnceLoaded(t *testing.T) {
	fetcher := &flakyEPSS{fails: 2, cat: epss.NewCatalog(map[string]float64{"CVE-2024-1": 0.6})}
	cache := epss.NewCache()
	loadEPSS(t.Context(), fetcher, cache, time.Millisecond)
	require.True(t, cache.Loaded())
	require.Equal(t, int64(3), fetcher.calls.Load(), "two failures, one success, then no further download")
}
