package enrich

import (
	"context"
	"errors"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// measureMustFixBlast fills the blast axis of in. Only a walk that answered
// sets blastKnown; a walk no current correlation sweep stands behind sets
// blastStale, so the classifier can tell it from one that cannot be walked.
//
// blast == nil (unset seam) is a deliberate, permanent no-op and logs
// nothing: only an ACTUAL failed walk (blast wired, this call errored) warns.
// At enrich sweep volume this can still mean one WARN per finding per sweep in
// a deployment where the walk is persistently failing; if that shape shows up
// in practice, downgrade to a rate-limited or aggregate log rather than
// removing the signal.
func measureMustFixBlast(ctx context.Context, f finding.Finding, blast BlastRadiusCounter, in *mustFixInputs) {
	if blast == nil {
		return
	}
	n, err := blast.BlastRadiusCount(ctx, f.ResourceID, blastDepth)
	switch {
	case err == nil:
		in.blast, in.blastKnown = n, true
	case errors.Is(err, asset.ErrBlastUnwalkable):
		// Structural and expected for every such finding: unmeasured, not a fault.
		log.FromContext(ctx).Debug().Err(err).Str("resource_id", f.ResourceID).
			Msg("must_fix: the graph does not walk this resource type, blast axis unmeasured")
	case errors.Is(err, asset.ErrBlastStale):
		in.blastStale = true
		log.FromContext(ctx).Debug().Err(err).Str("resource_id", f.ResourceID).
			Msg("must_fix: no current correlation sweep covers the resource, blast axis unmeasured")
	default:
		log.FromContext(ctx).Warn().Err(err).Str("resource_id", f.ResourceID).
			Msg("must_fix: blast radius walk failed, blast axis unmeasured")
	}
}
