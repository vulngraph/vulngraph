package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type scriptedSBOMCoverage struct {
	cov asset.RepoSBOMCoverage
	err error
}

func (s *scriptedSBOMCoverage) RepoSBOMCoverage(context.Context) (asset.RepoSBOMCoverage, error) {
	return s.cov, s.err
}

var (
	sbomFull    = asset.RepoSBOMCoverage{Read: 100}
	sbomPartial = asset.RepoSBOMCoverage{Read: 98, Unread: 2}
)

// A language package was classed contained while every repository SBOM read.
// When coverage drops (98 of 100 read), the class no longer stands, so the
// change gate must let the finding through to re-classify it unknown. The new
// state is stable, and a failed coverage read moves nothing.
func TestEnrichWorker_RepoSBOMCoverageDropReEnrichesAPackage(t *testing.T) {
	f := finding.Finding{ID: "f1", Source: "supply_chain", CheckID: "GO-2024-0001", ResourceID: "pkg:golang/golang.org/x/net@v0.27.0",
		Severity: finding.SeverityHigh, Score: enrich.ThresholdPipeline}
	in := fingerprintInput(f)
	in.RepoSBOMCoverage = "full"
	cache := newFakeEnrichCache()
	cache.entries["f1"] = enrichcache.Entry{FindingID: f.ID, InputFP: enrichcache.Fingerprint(in), EnrichedAt: gateNow.Add(-10 * time.Minute)}
	e := &fakeEnricher{score: enrich.Score{Value: enrich.ThresholdPipeline - 1, Band: enrich.BandMonitor}}
	w := gatedWorker(e, cache, f)
	src := &scriptedSBOMCoverage{cov: sbomFull}
	w.coverage = &stickySBOMCoverage{src: src}
	job := &river.Job[EnrichArgs]{Args: EnrichArgs{FindingID: f.ID}}

	require.NoError(t, w.Work(context.Background(), job))
	require.Zero(t, e.calls, "coverage still full: nothing changed")

	src.cov = sbomPartial
	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, 1, e.calls, "coverage dropped: re-enrich, so a contained class goes back to unknown")

	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, 1, e.calls, "the partial state is stable")

	src.err = errors.New("ch down")
	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, 1, e.calls, "an unreadable coverage keeps the last state read")
}

// Only a language package's class rests on the repository lineage. A distro
// package stands on its runtime lineage and any other finding on neither, so
// their fingerprints never carry the term.
func TestRepoSBOMCoverageFor(t *testing.T) {
	src := &scriptedSBOMCoverage{cov: sbomPartial}
	w := &EnrichWorker{coverage: &stickySBOMCoverage{src: src}}
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		f    finding.Finding
		want string
	}{
		{"language package", finding.Finding{Source: "supply_chain", ResourceID: "pkg:npm/tar@6.2.0"}, "partial"},
		{"distro package", finding.Finding{Source: "supply_chain", ResourceID: "pkg:deb/ubuntu/libc6@2.35"}, ""},
		{"code scanning alert on a repository", finding.Finding{Source: "supply_chain", ResourceID: "example-org/example-repo"}, ""},
		{"not supply chain", finding.Finding{Source: "vm_vuln", ResourceID: "pkg:npm/tar@6.2.0"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, w.repoSBOMCoverageFor(ctx, tc.f))
		})
	}
	src.cov = sbomFull
	require.Equal(t, "full", w.repoSBOMCoverageFor(ctx, finding.Finding{Source: "supply_chain", ResourceID: "pkg:npm/tar@6.2.0"}))

	fresh := &EnrichWorker{coverage: &stickySBOMCoverage{src: &scriptedSBOMCoverage{err: errors.New("ch down")}}}
	require.Empty(t, fresh.repoSBOMCoverageFor(ctx, finding.Finding{Source: "supply_chain", ResourceID: "pkg:npm/tar@6.2.0"}),
		"no coverage read yet: unread, never a full read")
	require.Empty(t, (&EnrichWorker{}).repoSBOMCoverageFor(ctx, finding.Finding{Source: "supply_chain", ResourceID: "pkg:npm/tar@6.2.0"}))
}
