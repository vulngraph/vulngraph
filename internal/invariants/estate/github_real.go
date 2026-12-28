package estate

import (
	"context"
	"fmt"
	"sync"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// RealInstallation is the GitHub installation the production collector reads
// from a protocol fixture (internal/invariants/conformance.GitHub), beside
// the scripted installation 1. It has enough repositories for two batches,
// so its syncs split into an installation unit and repository batches
// (ADR 117).
const (
	RealInstallation = "2"
	RealRepos        = 55
)

// RealRepoName is the real installation's i-th repository.
func RealRepoName(i int) string { return fmt.Sprintf("acme/svc-%02d", i) }

// GitHubRouter is the GitHub collector the suite registers: installation 1
// goes to the scripted collector, RealInstallation to the production one.
// It is a ScopedCollector, so the real installation's syncs split as in
// production; the scripted one plans a single unit and is never split. It
// keeps the real installation's retirement evidence for the deletion checks.
type GitHubRouter struct {
	Scripted *GitHub

	mu   sync.Mutex
	real collect.ScopedCollector
	last collect.Result
}

// SetReal names the production collector, once the worker has wired it.
func (r *GitHubRouter) SetReal(c collect.ScopedCollector) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.real = c
}

func (r *GitHubRouter) realCollector() collect.ScopedCollector {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.real
}

var _ collect.ScopedCollector = (*GitHubRouter)(nil)

func isReal(cfg map[string]string) bool { return cfg["installation_id"] == RealInstallation }

// Last is the real installation's last sweep's retirement evidence.
func (r *GitHubRouter) Last() collect.Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

func (r *GitHubRouter) keep(res collect.Result, err error) (collect.Result, error) {
	if err != nil {
		return res, fmt.Errorf("estate: real GitHub: %w", err)
	}
	r.mu.Lock()
	r.last = res
	r.mu.Unlock()
	return res, nil
}

// Collect routes one sweep.
func (r *GitHubRouter) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	if !isReal(cfg) {
		return r.Scripted.Collect(ctx, cfg)
	}
	return r.keep(r.realCollector().Collect(ctx, cfg))
}

// PlanScopes plans the real installation's units; the scripted one is one
// unit, which the sync collects in one job.
func (r *GitHubRouter) PlanScopes(ctx context.Context, cfg map[string]string) ([][]string, error) {
	if !isReal(cfg) {
		return nil, nil
	}
	units, err := r.realCollector().PlanScopes(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("PlanScopes: %w", err)
	}
	return units, nil
}

// CollectScopes reads one of the real installation's units.
func (r *GitHubRouter) CollectScopes(ctx context.Context, cfg map[string]string, scopes []string) (collect.Part, error) {
	if !isReal(cfg) {
		return collect.Part{}, fmt.Errorf("estate: the scripted installation is never split")
	}
	p, err := r.realCollector().CollectScopes(ctx, cfg, scopes)
	if err != nil {
		return p, fmt.Errorf("CollectScopes: %w", err)
	}
	return p, nil
}

// Join joins the real installation's parts. What it keeps is the sweep as
// the sync writes it: the unread units' claims dropped (holdUnread).
func (r *GitHubRouter) Join(ctx context.Context, cfg map[string]string, parts []collect.Part, unread []string) (collect.Result, error) {
	res, err := r.realCollector().Join(ctx, cfg, parts, unread)
	if err != nil {
		return res, fmt.Errorf("Join: %w", err)
	}
	kept := collect.Result{Assets: res.Assets, Superseded: res.Superseded, OCITerminal: res.OCITerminal}
	for _, se := range res.CompletedEnumerations {
		kept.MarkCompleteFor(se.Account, se.Scope, se.Types, se.Count)
	}
	kept.DropCompleteIn(unread)
	r.mu.Lock()
	r.last = kept
	r.mu.Unlock()
	return res, nil
}
