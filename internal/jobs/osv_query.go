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

const (
	// osvReconcileAllowance is the time a run keeps, after its last advisory
	// dispatch, for the reconcile and the stamps. The reconcile pages every
	// open supply_chain finding osvReconcilePageLimit (200) at a time: ~500
	// pages for 100k findings at an estimated 0.2-0.5 s a ClickHouse page read
	// is 2-4 minutes, then the resolves and the stamp write. 8 minutes keeps
	// double that, so a pass too big for one run still stamps what it read
	// and the next run asks only for the remainder.
	osvReconcileAllowance = 8 * time.Minute
	// osvFlushFindings is how many findings are buffered before a write.
	osvFlushFindings = 2000
)

// osvReadBy is when the refresh stops dispatching advisory reads: the job's
// deadline (River's Timeout) less osvReconcileAllowance. A context without a
// deadline reads to the end.
func osvReadBy(ctx context.Context) time.Time {
	deadline, ok := ctx.Deadline()
	if !ok {
		return time.Time{}
	}
	return deadline.Add(-osvReconcileAllowance)
}

// osvPass is what one refresh's advisory reads hand on to the reconcile and
// the stamps: the findings themselves are written as packages complete and
// dropped.
type osvPass struct {
	// recorded holds the id of every finding recorded this run.
	recorded map[string]bool
	// incomplete lists the packages without a complete advisory read.
	incomplete map[osv.Package]bool
	// hydrateIncomplete counts the packages the querier itself could not read
	// in full. A failed advisory hydrate, or one not read before the read
	// deadline, is retried soon (osvRetryIncomplete); a capacity deferral fails
	// QueryEach and snoozes the job instead.
	hydrateIncomplete int
	findings          int
}

// queryAndRecord asks OSV about pkgs and records each package's findings once
// its advisories are read (osv.Client.QueryEach), in batches of
// osvFlushFindings, so a pass holds the answers of packages still being read,
// not the inventory's. Nothing is stamped or reconciled here: a pass that
// fails part-way has recorded some findings, which the next run records again
// under the same ids, and stamps nothing.
func (w *OSVWorker) queryAndRecord(ctx context.Context, pkgs []osv.Package, readBy time.Time, purlFor map[osv.Package][]string, binaryName, unsourced map[string]string) (osvPass, error) {
	pass := osvPass{recorded: map[string]bool{}, incomplete: map[osv.Package]bool{}}
	now := time.Now()
	var buf []finding.Finding
	flush := func() error {
		if len(buf) == 0 {
			return nil
		}
		if err := w.rekey.carry(ctx, buf); err != nil {
			return fmt.Errorf("record findings: %w", err)
		}
		if err := w.findings.RecordObserved(ctx, buf); err != nil {
			return fmt.Errorf("record findings: %w", err)
		}
		enqueueEnrichIfCapacity(ctx, buf)
		if pass.findings == 0 {
			// Kick a KEV refresh once per pass, on its first findings, so they get
			// their known_exploited flag before the daily KEV periodic fires, even
			// when the pass fails later.
			if client, cerr := river.ClientFromContextSafely[pgx.Tx](ctx); cerr == nil {
				if _, err := client.Insert(ctx, RefreshKEVArgs{}, nil); err != nil {
					log.FromContext(ctx).Warn().Err(err).Msg("osv: could not enqueue kev refresh")
				}
			}
		}
		for _, f := range buf {
			pass.recorded[f.ID] = true
		}
		pass.findings += len(buf)
		buf = nil
		return nil
	}

	var emptyInferred []osv.Package
	err := w.querier.QueryEach(ctx, pkgs, readBy, func(a osv.Answer) error {
		p := a.Package
		if a.Incomplete {
			pass.incomplete[p] = true
			pass.hydrateIncomplete++
		} else if len(a.Vulns) == 0 && inferredSourceOnly(p, purlFor[p], unsourced) {
			emptyInferred = append(emptyInferred, p)
		}
		if len(a.Vulns) == 0 {
			return nil
		}
		hits := osv.Hits(p, a.Vulns)
		// An unsourced binary asked by its own name matches any source of that
		// name at any version; only advisories for a version that source
		// actually shipped describe it (osv.ShippedUnder).
		var shipped []osv.Hit
		for _, purl := range purlFor[p] {
			purlHits := hits
			if unsourced[purl] != "" {
				if shipped == nil {
					shipped = osv.Hits(p, osv.ShippedUnder(p, a.Vulns))
				}
				purlHits = shipped
			}
			for _, h := range purlHits {
				buf = append(buf, supplyChainFinding(p, purl, binaryName[purl], h, now))
				if len(buf) >= osvFlushFindings {
					if err := flush(); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	if err == nil {
		err = flush()
	}
	if err != nil {
		return osvPass{}, fmt.Errorf("queryAndRecord: %w", err)
	}
	// An unsourced kernel asked by the source its version names
	// (distro.UbuntuKernelSource) that OSV answers with nothing is clean only
	// when OSV knows the name (unknownInferredSources). Otherwise it is
	// incomplete: never stamped scanned, never reconciled by absence.
	for p := range w.unknownInferredSources(ctx, emptyInferred) {
		pass.incomplete[p] = true
	}
	return pass, nil
}

// unknownInferredSources returns the packages of empty, each asked by an
// inferred source name (inferredSourceOnly) and answered in full with
// nothing, that OSV does not name in any advisory. A name OSV knows answered
// with nothing is clean: the backported kernel's own advisories leave its
// version unaffected, and the findings the old binary-name question raised on
// it are withdrawn. A failed check leaves every such package unknown.
func (w *OSVWorker) unknownInferredSources(ctx context.Context, empty []osv.Package) map[osv.Package]bool {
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
