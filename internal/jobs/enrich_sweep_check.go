package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type enrichmentDriftChecker interface {
	Page(context.Context, finding.SweepRange, string, int, time.Time) (finding.SweepKeyPage, []string, error)
}

type enrichmentCheckReader interface {
	EnrichmentCheckPage(context.Context, finding.SweepRange, string, int, time.Time, []string) (finding.SweepKeyPage, []finding.EnrichmentCheck, error)
}

type enrichmentSweepChecker struct {
	worker   *EnrichWorker
	findings enrichmentCheckReader
}

// Page filters drift admission only. The raw page still owns progress. Dirty
// rows are fetched again by the ordinary processor; this narrow projection must
// never become a scoring/persistence payload or an acknowledgement of pending work.
func (c *enrichmentSweepChecker) Page(ctx context.Context, scope finding.SweepRange, after string, limit int, before time.Time) (finding.SweepKeyPage, []string, error) {
	keys := append([]string{finding.SecretValidityKey}, rootCauseMetaKeys[scope.Source]...)
	if scope.Source == "cspm" {
		keys = append(keys, finding.GKEOpenEndpointKey)
	}
	page, rows, err := c.findings.EnrichmentCheckPage(ctx, scope, after, limit, before, keys)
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
	var peers map[string]string
	if scorer, ok := c.worker.enrich.(interface {
		PeerInputsForChecks(context.Context, []finding.EnrichmentCheck) map[string]string
	}); ok {
		peers = scorer.PeerInputsForChecks(ctx, rows)
	}
	var needed []string
	for start := 0; start < len(rows); start += finding.EnrichmentCheckLimit {
		if err := ctx.Err(); err != nil {
			return finding.SweepKeyPage{}, nil, fmt.Errorf("check enrichment inputs: %w", err)
		}
		part := rows[start:min(start+finding.EnrichmentCheckLimit, len(rows))]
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
		for _, row := range part {
			f := finding.Finding{ID: row.ID, Source: row.Source, Type: row.Type, Severity: row.Severity, ResourceID: row.ResourceID, CheckID: row.CheckID, ResolvedAt: row.ResolvedAt, Score: row.Score, KnownExploited: row.KnownExploited, Metadata: row.Metadata}
			if err := ctx.Err(); err != nil {
				return finding.SweepKeyPage{}, nil, fmt.Errorf("check enrichment inputs: %w", err)
			}
			if f.Resolved() || f.AlertOnly() {
				continue
			}
			cached, hit := cache[f.ID]
			in, _ := c.worker.fingerprintFor(ctx, f, cached.Graph)
			in.PeerInputs = peers[f.ID]
			if !c.worker.enrichmentFresh(f.Score, cached, hit, enrichcache.Fingerprint(in)) {
				needed = append(needed, f.ID)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return finding.SweepKeyPage{}, nil, fmt.Errorf("check enrichment inputs: %w", err)
	}
	return page, needed, nil
}
