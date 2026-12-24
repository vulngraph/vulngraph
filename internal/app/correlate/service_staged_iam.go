package correlate

import (
	"context"
	"fmt"
	"iter"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// runStagedCanAssume evaluates IAMCanAssume without holding every principal at
// once. A delegation to an account reads every principal of that account
// (accountTrustIndex), and as one context the principals' identity policies
// outgrew the context budget at ~3,500 roles, failing every correlate sweep.
//
// What a delegation needs of a principal is its sts:AssumeRole grant, which
// depends on the principal and its account's SCPs alone. So the principals
// are paged against the SCP context once, keeping only their grants (charged
// to the context budget), and the roles are then paged against that index.
// Every edge is the one IAMCanAssume derives from the same rows.
func (s *Service) runStagedCanAssume(ctx context.Context, snapshot stagedView, runner stagedRunner) error {
	scps, err := s.readStagedContext(ctx, snapshot, IAMCanAssume{}, []string{"aws_scp_set"}, nil)
	if err != nil {
		return err
	}
	index := newEvaluatedAccountTrustIndex()
	var used int64
	charge := func(bytes int64) error {
		if used+bytes > s.staged.ContextBytes {
			return fmt.Errorf("can_assume grant index (%d bytes over the %d budget): %w", used+bytes, s.staged.ContextBytes, ErrStagedBudget)
		}
		used += bytes
		return nil
	}
	if err := snapshot.Read(ctx, []string{"iam_role", "iam_user"}, nil, s.staged.PageRows, s.staged.PageBytes, func(page []asset.Asset) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return index.addPrincipals(runner.graph(append(slices.Clip(scps), page...)), charge)
	}); err != nil {
		return err
	}
	rule := stagedCanAssume{accounts: index}
	called := false
	// The grants are in the index, so the roles are read for their trust
	// documents alone: without identity policies, as a context holds them.
	if err := snapshot.ReadProjected(ctx, []string{"iam_role"}, nil, s.staged.PageRows, s.staged.PageBytes, true, func(page []asset.Asset) error {
		called = true
		return runner.run(rule, page)
	}); err != nil {
		return err
	}
	if !called {
		return runner.run(rule, nil)
	}
	return nil
}

// stagedCanAssume is IAMCanAssume over a page of roles, with the account
// delegations resolved against an index built from every principal.
type stagedCanAssume struct {
	IAMCanAssume
	accounts *accountTrustIndex
}

func (r stagedCanAssume) Correlate(g Graph) []asset.Edge     { return slices.Collect(r.Edges(g)) }
func (r stagedCanAssume) Edges(g Graph) iter.Seq[asset.Edge] { return canAssumeEdges(g, r.accounts) }
