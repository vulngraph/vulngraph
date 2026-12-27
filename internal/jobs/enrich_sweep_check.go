package jobs

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type enrichmentDriftChecker interface {
	Page(context.Context, finding.SweepRange, string, int, time.Time) (finding.SweepKeyPage, []string, error)
}

type enrichmentCheckReader interface {
	EnrichmentCheckPage(context.Context, finding.SweepRange, string, int, time.Time, []string, []string) (finding.SweepKeyPage, []finding.EnrichmentCheck, error)
}

// A drift check reads each finding's graph signals and peers, a few reads per
// finding, so a source page of thousands of findings outlived the sweep job's
// five-minute deadline and failed whole: nothing it had checked was kept, and
// the retry checked the same page again. A page now stops checking once
// checkPageBudget is spent, or checkDeadlineReserve before the job's deadline,
// and returns only the findings it checked, so the cursor advances past them
// and no further.
//
// Its graph inputs are read per page of enrich.MaxBatchFindings findings, as
// an enrich page reads them (preloadGraphPage): one remote graph call and one
// ClickHouse privesc count for the resources the graph cannot answer. Read per
// finding, every finding on a package counted that package's privesc findings
// again, the largest read on production ClickHouse.
const (
	checkPageBudget      = 90 * time.Second
	checkDeadlineReserve = 30 * time.Second
)

type enrichmentSweepChecker struct {
	worker   *EnrichWorker
	findings enrichmentCheckReader
	// now is the clock the page budget is measured on; nil is time.Now.
	now func() time.Time
}

// Page filters drift admission only. The raw page still owns progress. Dirty
// rows are fetched again by the ordinary processor; this narrow projection must
// never become a scoring/persistence payload or an acknowledgement of pending work.
func (c *enrichmentSweepChecker) Page(ctx context.Context, scope finding.SweepRange, after string, limit int, before time.Time) (finding.SweepKeyPage, []string, error) {
	now := c.now
	if now == nil {
		now = time.Now
	}
	stop := now().Add(checkPageBudget)
	if deadline, ok := ctx.Deadline(); ok && deadline.Add(-checkDeadlineReserve).Before(stop) {
		stop = deadline.Add(-checkDeadlineReserve)
	}
	keys := append([]string{finding.SecretValidityKey}, rootCauseMetaKeys[scope.Source]...)
	switch scope.Source {
	case "cspm":
		keys = append(keys, finding.GKEOpenEndpointKey)
	case "aws_guardduty":
		keys = append(keys, finding.GuardDutyUpdatedAtKey)
	}
	var reasons []string
	if scope.Source == "supply_chain" {
		reasons = enrich.RepoSBOMCoverageReasons()
	}
	page, rows, err := c.findings.EnrichmentCheckPage(ctx, scope, after, limit, before, keys, reasons)
	if err != nil {
		return finding.SweepKeyPage{}, nil, fmt.Errorf("check enrichment inputs: %w", err)
	}
	wanted := make(map[string]bool, len(page.IDs))
	for _, id := range page.IDs {
		wanted[id] = true
	}
	for _, row := range rows {
		if !wanted[row.ID] || row.Source != scope.Source {
			return finding.SweepKeyPage{}, nil, fmt.Errorf("check enrichment inputs: unexpected or repeated finding %q", row.ID)
		}
		delete(wanted, row.ID)
	}
	scorer, _ := c.worker.enrich.(interface {
		PeerInputsForChecks(context.Context, []finding.EnrichmentCheck) map[string]string
	})
	var needed []string
	for start := 0; start < len(rows); start += finding.EnrichmentCheckLimit {
		if err := ctx.Err(); err != nil {
			return finding.SweepKeyPage{}, nil, fmt.Errorf("check enrichment inputs: %w", err)
		}
		part := rows[start:min(start+finding.EnrichmentCheckLimit, len(rows))]
		var peers map[string]string
		if scorer != nil {
			peers = scorer.PeerInputsForChecks(ctx, part)
		}
		ids := make([]string, 0, len(part))
		for _, row := range part {
			ids = append(ids, row.ID)
		}
		cache := make(map[string]enrichcache.Entry, len(part))
		for offset := 0; offset < len(ids); offset += 128 {
			for id, entry := range c.worker.readEnrichmentCache(ctx, ids[offset:min(offset+128, len(ids))]) {
				cache[id] = entry
			}
		}
		pageCtx := ctx
		for i, row := range part {
			if err := ctx.Err(); err != nil {
				return finding.SweepKeyPage{}, nil, fmt.Errorf("check enrichment inputs: %w", err)
			}
			if start+i > 0 && !now().Before(stop) {
				return checkedPrefix(page, rows[start+i-1].ID), needed, nil
			}
			if i%enrich.MaxBatchFindings == 0 {
				pageCtx = c.worker.preloadGraphPage(ctx, checkedFindings(part[i:min(i+enrich.MaxBatchFindings, len(part))]))
			}
			f := checkFinding(row)
			if f.Resolved() || f.AlertOnly() {
				continue
			}
			cached, hit := cache[f.ID]
			in, _ := c.worker.fingerprintFor(pageCtx, f, cached.Graph)
			in.PeerInputs = peers[f.ID]
			fp := enrichcache.Fingerprint(in)
			if c.worker.enrichmentFresh(f.Score, cached, hit, fp) {
				c.worker.recordLegacyKey(ctx, f, cached)
				continue
			}
			// A logic bump misses every finding's gate at once. Admitting
			// them here re-scored the whole corpus in one wave behind the
			// re-enrichment pass's budget, so the drift sweep takes only
			// findings whose inputs moved; the pass re-scores the rest.
			if c.worker.logicOnlyStale(f.Score, cached, hit, fp, enrichcache.ContextFingerprint(in)) {
				continue
			}
			needed = append(needed, f.ID)
		}
	}
	if err := ctx.Err(); err != nil {
		return finding.SweepKeyPage{}, nil, fmt.Errorf("check enrichment inputs: %w", err)
	}
	return page, needed, nil
}

func checkFinding(row finding.EnrichmentCheck) finding.Finding {
	return finding.Finding{ID: row.ID, Source: row.Source, Type: row.Type, Severity: row.Severity, ResourceID: row.ResourceID, CheckID: row.CheckID, ResolvedAt: row.ResolvedAt, Score: row.Score, KnownExploited: row.KnownExploited, Metadata: row.Metadata, MustFixReason: row.MustFixReason}
}

// checkedFindings is the findings of rows a check fingerprints: resolved and
// alert-only ones are skipped, so their resources are not read.
func checkedFindings(rows []finding.EnrichmentCheck) []finding.Finding {
	out := make([]finding.Finding, 0, len(rows))
	for _, row := range rows {
		if f := checkFinding(row); !f.Resolved() && !f.AlertOnly() {
			out = append(out, f)
		}
	}
	return out
}

// checkedPrefix is the page cut after its last checked finding, last. The
// sweep resumes after last, so the unchecked rest is read again, never passed.
func checkedPrefix(page finding.SweepKeyPage, last string) finding.SweepKeyPage {
	end := slices.Index(page.IDs, last) + 1
	page.IDs = page.IDs[:end]
	page.AfterID = last
	page.Done = false
	return page
}
