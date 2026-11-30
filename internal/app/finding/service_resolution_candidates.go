package finding

import (
	"context"
	"fmt"
)

type resolutionCandidateReader interface {
	ResolutionCandidatesByResourceIDs(context.Context, []string) ([]ResolutionCandidate, error)
}

// ResolutionCandidatesByResourceIDs returns only the current open check/IaC
// identities needed to evaluate resolution. Resolve rehydrates selected IDs
// before writing; these candidates are never complete finding write models.
func (s *Service) ResolutionCandidatesByResourceIDs(ctx context.Context, ids []string) ([]ResolutionCandidate, error) {
	if reader, ok := s.repo.(resolutionCandidateReader); ok {
		rows, err := reader.ResolutionCandidatesByResourceIDs(ctx, ids)
		if err != nil {
			return nil, fmt.Errorf("ResolutionCandidatesByResourceIDs: %w", err)
		}
		return rows, nil
	}
	rows, err := s.repo.ByResourceIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ResolutionCandidatesByResourceIDs: %w", err)
	}
	var out []ResolutionCandidate
	for _, f := range rows {
		if (f.Source == "cspm" || f.Source == "iac_terraform") && !f.Resolved() {
			out = append(out, ResolutionCandidate{ID: f.ID, Source: f.Source, Type: f.Type,
				ResourceID: f.ResourceID, CheckID: f.CheckID, ResolvedAt: f.ResolvedAt})
		}
	}
	return out, nil
}
