package enrich

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// measureMustFixBlast fills the blast axis of in. Only a walk that answered
// sets blastKnown; a walk no current correlation sweep stands behind sets
// blastStale, so the classifier can tell it from one that cannot be walked.
//
// A count that is only a floor (the walk holds an AWS role or user, whose
// data-plane and out-of-inventory assume grants the graph does not model)
// sets blastFloor. At or above mustFixBlastThreshold the floor is still a real
// blast, so it stays known. Below it the floor says nothing about whether the
// blast is small, so it is not known: like a stale walk, it never reads as the
// "without the blast radius to promote it" of a routine privilege-escalation
// path.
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
	n, floor, err := blastMeasure(ctx, blast, f.ResourceID)
	switch {
	case err == nil:
		in.blast, in.blastFloor = n, floor
		in.blastKnown = floor == "" || n >= mustFixBlastThreshold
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

// blastMeasure counts the blast with its lower-bound reason when the counter
// can say (BlastRadiusMeasurer).
func blastMeasure(ctx context.Context, blast BlastRadiusCounter, resourceID string) (int, string, error) {
	if m, ok := blast.(BlastRadiusMeasurer); ok {
		return m.BlastRadiusMeasure(ctx, resourceID, blastDepth)
	}
	n, err := blast.BlastRadiusCount(ctx, resourceID, blastDepth)
	return n, "", err
}

// blastClause is the blast part of the must-fix reason: the radius when it is
// real blast, a floor named as one, or why it is unmeasured.
func blastClause(in mustFixInputs) string {
	switch {
	case in.blastKnown && in.blast >= mustFixBlastThreshold && in.blastFloor != "":
		return fmt.Sprintf("blast radius at least %d", in.blast)
	case in.blastKnown && in.blast >= mustFixBlastThreshold:
		return fmt.Sprintf("blast radius %d", in.blast)
	case in.blastStale:
		return blastStaleDetail
	case in.blastFloor != "":
		return fmt.Sprintf("blast radius unmeasured beyond a floor of %d: %s", in.blast, in.blastFloor)
	case !in.blastKnown:
		return "blast radius unmeasured"
	}
	return ""
}

// ReasonLeavesEvidenceUnmeasured reports whether a must-fix reason says part
// of its evidence was never read: an unmeasured blast radius, a deployment or
// validity that is unknown, an escalation target not read. The phrasings that
// carry those words are blastStaleDetail, kevDeployUnknownDetail and
// unknownEscalationDetail in mustfix.go.
func ReasonLeavesEvidenceUnmeasured(reason string) bool {
	return strings.Contains(reason, "unmeasured") || strings.Contains(reason, "unknown") || strings.Contains(reason, "not read")
}
