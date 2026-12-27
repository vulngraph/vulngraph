package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// osvPass is what one refresh's advisory reads hand on to the reconcile and
// the stamps: the findings themselves are recorded part by part and dropped.
type osvPass struct {
	// recorded holds the id of every finding recorded this run.
	recorded map[string]bool
	// incomplete lists the packages without a complete advisory read.
	incomplete map[osv.Package]bool
	// hydrateIncomplete counts the packages the querier itself could not read
	// in full. A failed advisory hydrate is retried soon (osvRetryIncomplete);
	// a capacity deferral fails QueryEach and snoozes the job instead.
	hydrateIncomplete int
	findings, parts   int
}

// queryAndRecord asks OSV about pkgs and records their findings one part at a
// time (osv.Client.QueryEach), so a pass holds one part's advisories and
// findings, not the inventory's. Nothing is stamped or reconciled here: a
// pass that fails part-way has recorded some findings, which the next run
// records again under the same ids, and stamps nothing.
func (w *OSVWorker) queryAndRecord(ctx context.Context, pkgs []osv.Package, purlFor map[osv.Package][]string, binaryName, unsourced map[string]string) (osvPass, error) {
	pass := osvPass{recorded: map[string]bool{}, incomplete: map[osv.Package]bool{}}
	now := time.Now()
	err := w.querier.QueryEach(ctx, pkgs, func(part osv.Part) error {
		pass.parts++
		pass.hydrateIncomplete += len(part.Incomplete)
		for p := range part.Incomplete {
			pass.incomplete[p] = true
		}
		// An unsourced kernel asked by the source its version names
		// (distro.UbuntuKernelSource) that OSV answers with nothing is clean only
		// when OSV knows the name (unknownInferredSources). Otherwise it is
		// incomplete: never stamped scanned, never reconciled by absence.
		for p := range w.unknownInferredSources(ctx, part, purlFor, unsourced) {
			pass.incomplete[p] = true
		}

		var found []finding.Finding
		for p, vulns := range part.Affected {
			hits := osv.Hits(p, vulns)
			// An unsourced binary asked by its own name matches any source of that
			// name at any version; only advisories for a version that source
			// actually shipped describe it (osv.ShippedUnder).
			var shipped []osv.Hit
			for _, purl := range purlFor[p] {
				purlHits := hits
				if unsourced[purl] != "" {
					if shipped == nil {
						shipped = osv.Hits(p, osv.ShippedUnder(p, vulns))
					}
					purlHits = shipped
				}
				for _, h := range purlHits {
					found = append(found, supplyChainFinding(p, purl, binaryName[purl], h, now))
				}
			}
		}
		if len(found) == 0 {
			return nil
		}
		if err := w.findings.RecordObserved(ctx, found); err != nil {
			return fmt.Errorf("record findings: %w", err)
		}
		enqueueEnrichIfCapacity(ctx, found)
		if pass.findings == 0 {
			// Kick a KEV refresh once per pass, on its first findings, so they get
			// their known_exploited flag before the daily KEV periodic fires, even
			// when a later part fails.
			if client, cerr := river.ClientFromContextSafely[pgx.Tx](ctx); cerr == nil {
				if _, err := client.Insert(ctx, RefreshKEVArgs{}, nil); err != nil {
					log.FromContext(ctx).Warn().Err(err).Msg("osv: could not enqueue kev refresh")
				}
			}
		}
		for _, f := range found {
			pass.recorded[f.ID] = true
		}
		pass.findings += len(found)
		return nil
	})
	if err != nil {
		return osvPass{}, fmt.Errorf("queryAndRecord: %w", err)
	}
	return pass, nil
}

// unknownInferredSources returns the packages of part asked by an inferred
// source name (inferredSourceOnly) that OSV answered with nothing and that OSV
// does not name in any advisory. A name OSV knows answered with nothing is
// clean: the backported kernel's own advisories leave its version unaffected,
// and the findings the old binary-name question raised on it are withdrawn. A
// failed check leaves every such package unknown.
func (w *OSVWorker) unknownInferredSources(ctx context.Context, part osv.Part, purlFor map[osv.Package][]string, unsourced map[string]string) map[osv.Package]bool {
	var empty []osv.Package
	for _, p := range part.Packages {
		if len(part.Affected[p]) == 0 && !part.Incomplete[p] && inferredSourceOnly(p, purlFor[p], unsourced) {
			empty = append(empty, p)
		}
	}
	if len(empty) == 0 {
		return nil
	}
	unknown := make(map[osv.Package]bool, len(empty))
	known, err := w.querier.Known(ctx, empty)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Int("packages", len(empty)).
			Msg("osv: could not check inferred kernel sources — their empty answers stay unknown")
	}
	for _, p := range empty {
		if !known[p] {
			unknown[p] = true
		}
	}
	return unknown
}

// inferredSourceOnly reports whether every purl of p is an unsourced binary
// asked by a name other than its own: p's name was inferred, not recorded.
func inferredSourceOnly(p osv.Package, purls []string, unsourced map[string]string) bool {
	for _, purl := range purls {
		if binary := unsourced[purl]; binary == "" || binary == p.Name {
			return false
		}
	}
	return len(purls) > 0
}
