package asset

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// ExposureTier is the strongest internet-exposure tier of one asset over its
// fresh exposed_to_internet edges: confirmed, possible, none, or unknown.
//
// none is an answer, not an absence: it needs an asset of a type the exposure
// rules evaluate, no sign in its own metadata that exposure was claimed or
// could not be graded, and a completed sweep, within the freshness window,
// that is newer than the asset's last write. Anything less is unknown.
func (s *Service) ExposureTier(ctx context.Context, a Asset) (string, error) {
	edges, err := s.repo.EdgesOut(ctx, a.ID, "exposed_to_internet")
	if err != nil {
		return ExposureTierUnknown, fmt.Errorf("ExposureTier: %w", err)
	}
	possible := false
	for _, e := range edges {
		switch ExposureEdgeTier(e.Properties) {
		case PublicAccessConfirmed:
			return PublicAccessConfirmed, nil
		case PublicAccessPossible:
			possible = true
		}
	}
	if possible {
		return PublicAccessPossible, nil
	}
	if !graphschema.IsExposureEvaluated(a.Type) || exposureClaimed(a) {
		return ExposureTierUnknown, nil
	}
	sweep, err := s.repo.ExposureSweepTime(ctx)
	if err != nil {
		return ExposureTierUnknown, fmt.Errorf("ExposureTier: %w", err)
	}
	if sweep.IsZero() || s.now().Sub(sweep) > graphschema.EdgeFreshnessWindow || a.LastSeen.After(sweep) {
		return ExposureTierUnknown, nil
	}
	return PublicAccessNone, nil
}

// exposureClaimed is true when the asset's own metadata says it is, may be, or
// could not be graded as exposed, so a missing edge cannot be read as clean.
func exposureClaimed(a Asset) bool {
	switch a.Metadata[EdgePropPublicAccess] {
	case ExposureTierUnknown, PublicAccessPossible, PublicAccessConfirmed:
		return true
	}
	return a.Metadata["public"] == "true"
}
