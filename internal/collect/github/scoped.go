package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

var _ collect.ScopedCollector = (*Collector)(nil)

// repoBatchSize is how many repositories one unit reads. A sweep reads about
// 240 repositories in its 20 minutes (12 a minute, production, 2026-12-27),
// so a batch of 50 takes about four minutes, well inside a scope job's
// 14-minute collection budget, and a 1,044-repository installation is 21
// batches, about four rounds of six parallel units.
const repoBatchSize = 50

// unitSelection is what one part of a sweep reads.
type unitSelection struct {
	// installation is the installation-wide reads: the App inventory's and
	// the org posture's assets, image commits, departed repositories.
	installation bool
	// repos are the repositories it reads; nil reads every one.
	repos map[string]bool
}

// wholeSweep reads everything in one part, as a single-job sync does.
var wholeSweep = unitSelection{installation: true}

// split reports whether the part is one of several.
func (s unitSelection) split() bool { return s.repos != nil }

// of is the repositories s reads, in sweep order.
func (s unitSelection) of(all []repo) []repo {
	if s.repos == nil {
		return all
	}
	var out []repo
	for _, r := range all {
		if s.repos[r.FullName] {
			out = append(out, r)
		}
	}
	return out
}

// partCarry is what a part hands join besides its Result: what the
// installation's own listings are claimed complete on.
type partCarry struct {
	Installation      bool   `json:"installation,omitempty"`
	InstallationID    string `json:"installation_id"`
	ReposPartial      bool   `json:"repos_partial,omitempty"`
	RepoCount         int    `json:"repo_count"`
	WorkflowsComplete bool   `json:"workflows_complete,omitempty"`
	// WorkflowCounts is the part's workflow-inventory rows by asset type. A
	// carry without it (one written before it existed) proves no count, so
	// the installation's workflow claims wait for the next sweep.
	WorkflowCounts map[string]int `json:"workflow_counts"`
	// WorkflowAssets is WorkflowCounts summed, written only for a worker of
	// the previous release that joins this part during a rolling deploy: it
	// claims the installation's workflows and token scopes on this count, and
	// a carry without it would read as a claim of zero rows, which no lost
	// payload can fall short of. join ignores it. Remove it in the release
	// after the one that added workflow_counts.
	WorkflowAssets int `json:"workflow_assets"`
	// AppCoverage is the coverage of the App inventory this part read. Every
	// part writes it: a token scope's id names the App grant it resolved to,
	// so a part whose App read was not complete writes unresolved ids, and a
	// token claim resting on it would retire the stored resolved ones.
	AppCoverage      string `json:"app_coverage,omitempty"`
	AppInstallations int    `json:"app_installations,omitempty"`
	Orgs             int    `json:"orgs,omitempty"`
	PATs             int    `json:"pats,omitempty"`
	PATsComplete     bool   `json:"pats_complete,omitempty"`
	// SBOM is the part's SBOM outcomes, which join adds up into one note.
	SBOM *sbomCarry `json:"sbom,omitempty"`
	// Cut: the part's context ended before it read everything it set out to.
	Cut bool `json:"cut,omitempty"`
	// Repos are the repositories the installation unit listed, which the
	// parts together must have read before its listings are claimed.
	Repos []string `json:"repos,omitempty"`
}

// collectPart is sweep over sel with its carry.
func (c *Collector) collectPart(ctx context.Context, cfg map[string]string, sel unitSelection) (collect.Part, error) {
	var carry partCarry
	res, err := c.sweep(ctx, cfg, sel, &carry)
	if err != nil {
		return collect.Part{}, err
	}
	unlisted(&res, sel)
	b, err := json.Marshal(carry)
	if err != nil {
		return collect.Part{}, fmt.Errorf("collectPart: carry: %w", err)
	}
	return collect.Part{Result: res, Carry: b}, nil
}

// unlisted marks unread the repositories a batch was planned to read that
// its own listing did not return: deleted since the plan, or a listing that
// drifted between pages. Either way nothing was read of them, so they are
// unread and the part partial, never dropped as if there were nothing to read.
func unlisted(res *collect.Result, sel unitSelection) {
	if !sel.split() {
		return
	}
	var missing []string
	for _, name := range slices.Sorted(maps.Keys(sel.repos)) {
		if !slices.Contains(res.ReadScopes, name) && !slices.Contains(res.UnreadScopes, name) {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return
	}
	res.Partial, res.BudgetOnly = true, false
	res.UnreadScopes = append(res.UnreadScopes, missing...)
	res.PartialReasons = append(res.PartialReasons, fmt.Sprintf(
		"%d repositories planned for this batch were not in its repository listing (deleted since the plan, or a listing that drifted); they are unread: %s", len(missing), scopeNames(missing)))
}

func scopeNames(names []string) string {
	names = slices.Sorted(slices.Values(names))
	listed := strings.Join(names[:min(len(names), 5)], ", ")
	if len(names) > 5 {
		listed += fmt.Sprintf(" and %d more", len(names)-5)
	}
	return listed
}

// PlanScopes implements collect.ScopedCollector: one unit for the
// installation-wide reads (scope: the installation id), then the
// repositories in sweep order, repoBatchSize a unit. A listing that paged out
// early is not split: the single-job sweep says why it is partial.
func (c *Collector) PlanScopes(ctx context.Context, cfg map[string]string) ([][]string, error) {
	installationID := cfg["installation_id"]
	baseURL := c.baseURL
	if base := cfg["base_url"]; base != "" {
		if err := checkBaseURL(base); err != nil {
			return nil, fmt.Errorf("PlanScopes: %w", err)
		}
		baseURL = base
	}
	jwtToken, err := appJWT(cfg["app_id"], cfg["private_key_pem"])
	if err != nil {
		return nil, fmt.Errorf("PlanScopes: %w", err)
	}
	ctx = withETagScope(ctx, baseURL, installationID)
	credential, err := c.installationTokenInfo(ctx, baseURL, installationID, jwtToken)
	if err != nil {
		return nil, fmt.Errorf("PlanScopes: %w", err)
	}
	repos, partial, err := c.listRepos(ctx, baseURL, credential.Token)
	if err != nil {
		return nil, fmt.Errorf("PlanScopes: %w", err)
	}
	if partial || len(repos) <= repoBatchSize {
		return nil, nil
	}
	return planUnits(installationID, repoNames(sweepOrder(cfg, repos))), nil
}

// planUnits is the installation unit, then names in batches.
func planUnits(installationID string, names []string) [][]string {
	units := [][]string{{installationID}}
	for start := 0; start < len(names); start += repoBatchSize {
		units = append(units, names[start:min(start+repoBatchSize, len(names))])
	}
	return units
}

// CollectScopes implements collect.ScopedCollector. A unit naming the
// installation id reads the installation-wide part; any other its
// repositories.
func (c *Collector) CollectScopes(ctx context.Context, cfg map[string]string, scopes []string) (collect.Part, error) {
	if len(scopes) == 0 {
		return collect.Part{}, errors.New("CollectScopes: no scope to read")
	}
	sel := unitSelection{repos: map[string]bool{}}
	for _, s := range scopes {
		if s == cfg["installation_id"] {
			sel.installation = true
		} else {
			sel.repos[s] = true
		}
	}
	part, err := c.collectPart(ctx, cfg, sel)
	if err != nil {
		return collect.Part{}, err
	}
	part.Scopes = scopes
	return part, nil
}

// Join implements collect.ScopedCollector.
func (c *Collector) Join(ctx context.Context, _ map[string]string, parts []collect.Part, unread []string) (collect.Result, error) {
	if len(parts) == 0 {
		return collect.Result{}, errors.New("Join: no scope reported")
	}
	return c.join(ctx, parts, unread)
}

// join merges the parts. A package two batches' SBOMs share is kept once.
// The installation's listings are claimed complete only when every unit
// reported, no part was cut and the repository listing was whole: each claim
// retires whatever stored row its listing no longer returns, so it may only
// rest on every repository's part.
func (c *Collector) join(ctx context.Context, parts []collect.Part, unread []string) (collect.Result, error) {
	res := collect.MergeParts(parts)
	res.Assets = dedupeAssets(res.Assets)
	if len(unread) > 0 {
		budgetOnly := collect.BudgetCutUnits(ctx) && (!res.Partial || res.BudgetOnly)
		res.Partial, res.BudgetOnly = true, budgetOnly
		res.PartialReasons = append(res.PartialReasons, fmt.Sprintf("scope units did not report; unread: %s", scopeNames(unread)))
		res.UnreadScopes = append(res.UnreadScopes, unread...)
		res.ReadScopes = slices.DeleteFunc(res.ReadScopes, func(s string) bool { return slices.Contains(unread, s) })
		res.DropCompleteIn(unread)
	}
	seenUnread := map[string]bool{}
	res.UnreadScopes = slices.DeleteFunc(res.UnreadScopes, func(s string) bool {
		seen := seenUnread[s]
		seenUnread[s] = true
		return seen
	})
	var inst *partCarry
	workflowsComplete, workflowCounts, cut := true, map[string]int{}, false
	appsComplete := true
	sboms := make([]*sbomCarry, 0, len(parts))
	for _, p := range parts {
		var pc partCarry
		if err := json.Unmarshal(p.Carry, &pc); err != nil {
			return collect.Result{}, fmt.Errorf("join: part %v: %w", p.Scopes, err)
		}
		sboms = append(sboms, pc.SBOM)
		workflowsComplete = workflowsComplete && pc.WorkflowsComplete && pc.WorkflowCounts != nil
		for t, n := range pc.WorkflowCounts {
			workflowCounts[t] += n
		}
		cut = cut || pc.Cut
		appsComplete = appsComplete && pc.AppCoverage == "complete"
		if pc.Installation {
			inst = &pc
		}
	}
	res.PartialReasons = joinSBOMNotes(res.PartialReasons, sboms)
	if inst != nil {
		// A listed repository no part read, and none named unread, is unread
		// all the same: the sweep is partial for it, and the claims below,
		// which would retire its rows, wait for it.
		if missing := missingFromListing(inst.Repos, res.ReadScopes, res.UnreadScopes, unread); len(missing) > 0 {
			res.Partial, res.BudgetOnly = true, false
			res.UnreadScopes = append(res.UnreadScopes, missing...)
			res.PartialReasons = append(res.PartialReasons, fmt.Sprintf(
				"%d repositories the installation lists were read by no batch (missing from the plan, or from a batch's listing); they are unread: %s", len(missing), scopeNames(missing)))
		}
	}
	if inst != nil && !cut && len(unread) == 0 && len(res.UnreadScopes) == 0 && !inst.ReposPartial {
		installationClaims(&res, *inst, workflowClaim{complete: workflowsComplete, appsComplete: appsComplete, counts: workflowCounts})
	}
	return res, nil
}

// missingFromListing is the repositories the installation unit listed that
// no part read and none of the scope lists names. The installation's claims
// retire whatever stored row of a repository no part returned, so they rest
// on what the parts read, not on what was planned: a repository the plan
// missed, or that a batch's listing dropped, is read by no part.
func missingFromListing(listed []string, accounted ...[]string) []string {
	have := map[string]bool{}
	for _, scopes := range accounted {
		for _, s := range scopes {
			have[s] = true
		}
	}
	var missing []string
	for _, name := range listed {
		if !have[name] {
			missing = append(missing, name)
			have[name] = true
		}
	}
	return missing
}

// installationClaims claims the installation's listings complete: its
// repositories, workflows, App token scopes and installations, organizations
// and, when the permission allowed every page, personal access tokens. Only
// join calls it, once every repository's part is in.
func installationClaims(res *collect.Result, inst partCarry, wf workflowClaim) {
	id := inst.InstallationID
	res.MarkComplete(id+"/github:repos", []string{"github_repo"}, inst.RepoCount)
	if wf.complete {
		markWorkflowTypes(res, id+"/github:workflows", wf.counts)
	}
	if inst.AppCoverage == "complete" {
		if wf.complete && wf.appsComplete {
			res.MarkComplete(id+"/github:tokens", []string{"github_app_token_scope"}, wf.counts["github_app_token_scope"])
		}
		// Each installation is one installation row and one grant row; each
		// type is claimed with its own count, as the sync checks it.
		res.MarkComplete(id+"/github:installations", []string{"github_app_installation"}, inst.AppInstallations)
		res.MarkComplete(id+"/github:installations", []string{"github_app_grant"}, inst.AppInstallations)
	}
	// Organizations come from the complete repository list; tokens only from a
	// listing the permission allowed and every page of which was read.
	res.MarkComplete(id+"/github:orgs", []string{"github_org"}, inst.Orgs)
	if inst.PATsComplete {
		res.MarkComplete(id+"/github:pats", []string{"github_pat"}, inst.PATs)
	}
}

// workflowClaim is what the parts together prove of the installation's
// workflows: complete when every part read every repository's workflows
// (and carried their counts), appsComplete when every part's App inventory
// read was complete, which the token scopes' ids rest on.
type workflowClaim struct {
	complete, appsComplete bool
	counts                 map[string]int
}

// countByType is assets' row count per asset type, never nil.
func countByType(assets []asset.Asset) map[string]int {
	out := map[string]int{}
	for _, a := range assets {
		out[a.Type]++
	}
	return out
}

// dedupeAssets keeps the first of assets that share an id and a type: the
// same package read by two batches' SBOMs.
func dedupeAssets(assets []asset.Asset) []asset.Asset {
	type key struct{ id, typ string }
	seen := make(map[key]bool, len(assets))
	out := assets[:0]
	for _, a := range assets {
		k := key{a.ID, a.Type}
		if !seen[k] {
			seen[k] = true
			out = append(out, a)
		}
	}
	return out
}
