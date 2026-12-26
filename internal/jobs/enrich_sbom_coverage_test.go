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
		Severity: finding.SeverityHigh, Score: enrich.ThresholdPipeline, MustFixClass: enrich.MustFixContained,
		MustFixReason: enrich.RepoSBOMCoverageReasons()[0]}
	in := fingerprintInput(f)
	in.RepoSBOMCoverage = "full"
	cache := newFakeEnrichCache()
	cache.entries["f1"] = enrichcache.Entry{FindingID: f.ID, InputFP: enrichcache.Fingerprint(in), EnrichedAt: gateNow.Add(-10 * time.Minute)}
	e := &fakeEnricher{score: enrich.Score{Value: enrich.ThresholdPipeline - 1, Band: enrich.BandMonitor, MustFixReason: enrich.RepoSBOMCoverageReasons()[1]}}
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

// Coverage is one estate-wide flag: one repository's SBOM read failing must
// not re-enrich every package. A finding whose class did not turn on it keeps
// its fingerprint through a flip.
func TestEnrichWorker_RepoSBOMCoverageFlipLeavesUnaffectedFindings(t *testing.T) {
	f := finding.Finding{ID: "f1", Source: "supply_chain", CheckID: "GO-2024-0001", ResourceID: "pkg:golang/golang.org/x/net@v0.27.0",
		Severity: finding.SeverityHigh, Score: enrich.ThresholdPipeline, MustFixClass: enrich.MustFixElevated,
		MustFixReason: "vulnerable package runs on a workload with a modeled internet path (container image or VM)"}
	cache := newFakeEnrichCache()
	cache.entries["f1"] = cachedFP(f, 10*time.Minute)
	e := &fakeEnricher{score: enrich.Score{Value: enrich.ThresholdPipeline - 1, Band: enrich.BandMonitor, MustFixReason: f.MustFixReason}}
	w := gatedWorker(e, cache, f)
	src := &scriptedSBOMCoverage{cov: sbomFull}
	w.coverage = &stickySBOMCoverage{src: src}
	job := &river.Job[EnrichArgs]{Args: EnrichArgs{FindingID: f.ID}}
	for _, cov := range []asset.RepoSBOMCoverage{sbomFull, sbomPartial, sbomFull} {
		src.cov = cov
		require.NoError(t, w.Work(context.Background(), job))
	}
	require.Zero(t, e.calls, "a coverage flip moves no fingerprint whose class did not rest on it")
}

// Only a supply-chain finding whose stored reason turned on the repository
// lineage carries the term. A distro package's contained reason rests on its
// runtime lineage, and every other reason was decided before coverage.
func TestRepoSBOMCoverageFor(t *testing.T) {
	src := &scriptedSBOMCoverage{cov: sbomPartial}
	w := &EnrichWorker{coverage: &stickySBOMCoverage{src: src}}
	ctx := context.Background()
	reasons := enrich.RepoSBOMCoverageReasons()
	pkg := func(reason string) finding.Finding {
		return finding.Finding{Source: "supply_chain", ResourceID: "pkg:npm/tar@6.2.0", MustFixReason: reason}
	}
	for _, tc := range []struct {
		name string
		f    finding.Finding
		want string
	}{
		{"contained on a full repository read", pkg(reasons[0]), "partial"},
		{"unknown: repository lineage unread", pkg(reasons[1]), "partial"},
		{"reason with an appended suffix", pkg(reasons[0] + " · peer note"), "partial"},
		{"elevated on exposure", pkg("vulnerable package runs on a workload with a modeled internet path (container image or VM)"), ""},
		{"distro package contained on its runtime lineage", finding.Finding{Source: "supply_chain", ResourceID: "pkg:deb/ubuntu/libc6@2.35",
			MustFixReason: "distro package runs only on workloads with no modeled internet path"}, ""},
		{"not yet enriched", pkg(""), ""},
		{"not supply chain", finding.Finding{Source: "vm_vuln", ResourceID: "pkg:npm/tar@6.2.0", MustFixReason: reasons[0]}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, w.repoSBOMCoverageFor(ctx, tc.f))
		})
	}
	src.cov = sbomFull
	require.Equal(t, "full", w.repoSBOMCoverageFor(ctx, pkg(reasons[0])))

	fresh := &EnrichWorker{coverage: &stickySBOMCoverage{src: &scriptedSBOMCoverage{err: errors.New("ch down")}}}
	require.Empty(t, fresh.repoSBOMCoverageFor(ctx, pkg(reasons[0])), "no coverage read yet: unread, never a full read")
	require.Empty(t, (&EnrichWorker{}).repoSBOMCoverageFor(ctx, pkg(reasons[0])))
}

// A brand-new language package has no stored reason, so its first visit
// hashes no coverage term; the enrichment classes it contained. The recorded
// fingerprint must carry the term for that reason, or the next visit, and the
// next drift check, would miss the gate and enrich and decide it again.
func TestEnrichWorker_NewPackageClassedContainedIsEnrichedOnce(t *testing.T) {
	contained := enrich.RepoSBOMCoverageReasons()[0]
	f := finding.Finding{ID: "f1", Source: "supply_chain", Type: "vulnerable_dependency", CheckID: "GO-2024-0001",
		ResourceID: "pkg:golang/golang.org/x/net@v0.27.0", Severity: finding.SeverityHigh}
	cache := newFakeEnrichCache()
	e := &fakeEnricher{score: enrich.Score{Value: enrich.ThresholdPipeline - 1, Band: enrich.BandMonitor,
		MustFixClass: enrich.MustFixContained, MustFixReason: contained}}
	w := gatedWorker(e, cache, f)
	w.coverage = &stickySBOMCoverage{src: &scriptedSBOMCoverage{cov: sbomFull}}
	job := &river.Job[EnrichArgs]{Args: EnrichArgs{FindingID: f.ID}}

	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, 1, e.calls)

	// What the enrichment persisted.
	stored := f
	stored.Score, stored.MustFixClass, stored.MustFixReason = e.score.Value, enrich.MustFixContained, contained
	w.findings = newFakeFetcher(stored)
	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, 1, e.calls, "the second visit matches the recorded fingerprint")

	reader := &sweepCheckReader{rows: map[string]finding.Finding{stored.ID: stored}}
	got, err := checkTestIDs(&enrichmentSweepChecker{worker: w, findings: reader}, t.Context(), stored.Source, []string{stored.ID})
	require.NoError(t, err)
	require.Empty(t, got, "the drift check admits nothing")
}
