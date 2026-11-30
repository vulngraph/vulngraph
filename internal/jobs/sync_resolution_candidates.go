package jobs

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type resolutionCandidateReader interface {
	ResolutionCandidatesByResourceIDs(context.Context, []string) ([]finding.ResolutionCandidate, error)
}

func resolutionCandidates(ctx context.Context, svc findingLifecycler, ids []string) ([]finding.Finding, error) {
	reader, ok := svc.(resolutionCandidateReader)
	if !ok {
		return svc.ByResourceIDs(ctx, ids)
	}
	rows, err := reader.ResolutionCandidatesByResourceIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("resolutionCandidates: %w", err)
	}
	out := make([]finding.Finding, len(rows))
	for i, c := range rows {
		out[i] = finding.Finding{ID: c.ID, Source: c.Source, Type: c.Type,
			ResourceID: c.ResourceID, CheckID: c.CheckID, ResolvedAt: c.ResolvedAt}
	}
	return out, nil
}

func (s checkScopedLifecycler) ResolutionCandidatesByResourceIDs(ctx context.Context, ids []string) ([]finding.ResolutionCandidate, error) {
	rows, err := resolutionCandidates(ctx, s.findingLifecycler, ids)
	if err != nil {
		return nil, err
	}
	var out []finding.ResolutionCandidate
	for _, f := range rows {
		if s.checkIDs[f.CheckID] {
			out = append(out, finding.ResolutionCandidate{ID: f.ID, Source: f.Source, Type: f.Type,
				ResourceID: f.ResourceID, CheckID: f.CheckID, ResolvedAt: f.ResolvedAt})
		}
	}
	return out, nil
}
