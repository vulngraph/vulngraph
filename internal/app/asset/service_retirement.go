package asset

import (
	"context"
	"fmt"
	"time"
)

// VerifyDepartedAssets also recognizes authoritative cloud deletions after
// inventory retirement removed the asset row. Newer observations take precedence.
func (s *Service) VerifyDepartedAssets(ctx context.Context, ids []string) (map[string]bool, error) {
	out, err := s.repo.VerifyExpiredEphemeral(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("VerifyDepartedAssets: liveness: %w", err)
	}
	if out == nil {
		out = map[string]bool{}
	}
	return s.verifyDeletedAssets(ctx, ids, out)
}

// VerifyDeletedAssets distinguishes authoritative deletion from an uncollected
// identity. A successful observation at or after the proof permits reappearance.
// Read proofs in bounded batches; only proven IDs need observation hydration.
func (s *Service) VerifyDeletedAssets(ctx context.Context, ids []string) (map[string]bool, error) {
	return s.verifyDeletedAssets(ctx, ids, map[string]bool{})
}

// deletionProofBatch bounds the ids of one deletion-proof read.
const deletionProofBatch = 500

func (s *Service) verifyDeletedAssets(ctx context.Context, ids []string, out map[string]bool) (map[string]bool, error) {
	if s.deletionProofs == nil {
		return out, nil
	}
	for start := 0; start < len(ids); start += deletionProofBatch {
		chunk := ids[start:min(start+deletionProofBatch, len(ids))]
		proofs, err := s.deletionProofs.AssetDeletions(ctx, chunk)
		if err != nil {
			return nil, fmt.Errorf("VerifyDeletedAssets: proofs: %w", err)
		}
		if len(proofs) == 0 {
			continue
		}
		candidates := make([]string, 0, len(proofs))
		for id := range proofs {
			candidates = append(candidates, id)
		}
		observed, err := s.repo.ByIDs(ctx, candidates)
		if err != nil {
			return nil, fmt.Errorf("VerifyDeletedAssets: observations: %w", err)
		}
		for _, a := range observed {
			if !observedBeforeDeletion(a.LastSeen, proofs[a.ID]) {
				delete(proofs, a.ID)
				delete(out, a.ID)
			}
		}
		for id := range proofs {
			out[id] = true
		}
	}
	return out, nil
}

// Whole seconds may have lost their fractional component before the precision
// migration. Match the conservative per-row predicate in the retirement repo.
func observedBeforeDeletion(observed, cutoff time.Time) bool {
	if observed.Nanosecond() == 0 {
		observed = observed.Add(time.Second - time.Nanosecond)
	}
	return observed.Before(cutoff)
}

// RetireSupersededEdges deletes the stored versions of edges a complete edge
// set (collect.Result.CompleteEdgeSets) no longer holds, older than before.
func (s *Service) RetireSupersededEdges(ctx context.Context, edges []Edge, before time.Time) error {
	for start := 0; start < len(edges); start += maxSupersededEdges {
		batch := edges[start:min(start+maxSupersededEdges, len(edges))]
		if err := s.markedDelete(ctx, func() error { return s.repo.RetireSupersededEdges(ctx, batch, before) }); err != nil {
			return fmt.Errorf("RetireSupersededEdges: %w", err)
		}
	}
	return nil
}

func (s *Service) RetireAssets(ctx context.Context, deletions map[string]time.Time) ([]string, error) {
	var ids []string
	err := s.markedDelete(ctx, func() error {
		var err error
		ids, err = s.repo.RetireAssets(ctx, deletions)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("RetireAssets: %w", err)
	}
	return ids, nil
}
