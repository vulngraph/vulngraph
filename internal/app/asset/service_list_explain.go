package asset

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// explain fills what each row needs to be read at a glance, one batched read
// per part: its finding rollup (unless the ranking already carried it), its
// worst finding, its exposure claim, its owner, where a package or image is,
// what the search matched and its account's name. A part that cannot be read
// leaves its Known flag false on every row; the page still renders.
func (l *Lister) explain(ctx context.Context, page *Page, term SearchTerm, rankedRisk bool) {
	if len(page.Items) == 0 {
		return
	}
	ids := make([]string, len(page.Items))
	assets := make([]Asset, len(page.Items))
	for i, it := range page.Items {
		ids[i], assets[i] = it.ID, it.Asset
	}
	// A ranked order's rows carry the ranking's risk; the rest (all rows of
	// any other order, and a ranked order's unscored tail) read it here.
	var need []string
	for _, it := range page.Items {
		if !rankedRisk || !it.RiskKnown {
			need = append(need, it.ID)
		}
	}
	var risk map[string]AssetRisk
	riskKnown := true
	if len(need) > 0 {
		risk, riskKnown = l.riskFor(ctx, need)
	}
	top, topKnown := l.topFindings(ctx, ids)
	claims, err := l.svc.ExposureClaims(ctx, ids)
	exposureKnown := err == nil
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset list: exposure claims unreadable; rows show exposure unknown")
	}
	owners, err := l.svc.ResolveOwners(ctx, assets, l.ownerKeys)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset list: owners unresolved; rows show owner unknown")
	}
	footprints, fpErr := l.footprints(ctx, assets)
	if fpErr != nil {
		log.FromContext(ctx).Warn().Err(fpErr).Msg("asset list: install locations unreadable; rows show them unknown")
	}
	for i := range page.Items {
		it := &page.Items[i]
		if !rankedRisk || !it.RiskKnown {
			it.Risk, it.RiskKnown = risk[it.ID], riskKnown
		}
		it.TopKnown = topKnown
		if tf, ok := top[it.ID]; ok {
			it.Top = &tf
		}
		it.Exposure = claims[it.ID]
		it.ExposureKnown = exposureKnown
		it.Owner, it.OwnerKnown = owners[it.ID]
		if hasFootprint(it.Type) {
			if fpErr != nil {
				it.FootprintWhy = "where it is installed could not be read"
			} else if fp, ok := footprints[it.ID]; ok {
				it.Footprint, it.FootprintKnown = &fp, true
			}
		}
		it.Match = MatchedOn(term, it.Asset)
	}
	names, err := l.repo.AccountNames(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset list: account names unreadable; accounts show their ids")
		return
	}
	page.AccountNames = map[string]string{}
	for _, it := range page.Items {
		if n, ok := names[it.AccountID]; ok {
			page.AccountNames[it.AccountID] = n
		}
	}
}

// riskFor is the finding rollup per asset and whether it was read.
func (l *Lister) riskFor(ctx context.Context, ids []string) (map[string]AssetRisk, bool) {
	if l.risk == nil {
		return nil, false
	}
	risk, err := l.risk.RiskByResource(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset list: risk rollup unreadable; rows show risk unmeasured")
		return nil, false
	}
	return risk, true
}

func (l *Lister) topFindings(ctx context.Context, ids []string) (map[string]TopFinding, bool) {
	if l.ranker == nil {
		return nil, false
	}
	top, err := l.ranker.TopFindings(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset list: worst findings unreadable; rows show no reason")
		return nil, false
	}
	return top, true
}

func hasFootprint(assetType string) bool {
	return assetType == "package" || assetType == "container_image"
}

// footprints reads where each package and image on the page is: three
// batched reads (runner counts, running images, image workloads) and one to
// name the top locations. Any read failing fails them all, so a row never
// shows a count from one read beside a verdict missing another's evidence.
func (l *Lister) footprints(ctx context.Context, assets []Asset) (map[string]Footprint, error) {
	var pkgs, images []string
	for _, a := range assets {
		switch a.Type {
		case "package":
			pkgs = append(pkgs, a.ID)
		case "container_image":
			images = append(images, a.ID)
		}
	}
	if len(pkgs) == 0 && len(images) == 0 {
		return nil, nil
	}
	counts, err := l.repo.PackageRunnerCounts(ctx, pkgs)
	if err != nil {
		return nil, fmt.Errorf("footprints: %w", err)
	}
	running, err := l.repo.PackageRunningImages(ctx, pkgs)
	if err != nil {
		return nil, fmt.Errorf("footprints: %w", err)
	}
	workloads, err := l.repo.ImageWorkloads(ctx, images)
	if err != nil {
		return nil, fmt.Errorf("footprints: %w", err)
	}
	gap := l.inventoryGap(ctx)
	out := make(map[string]Footprint, len(pkgs)+len(images))
	var locIDs []string
	for _, id := range pkgs {
		fp := PackageFootprint(counts[id], running[id], gap)
		out[id] = fp
		for _, loc := range fp.Top {
			locIDs = append(locIDs, loc.ID)
		}
	}
	for _, id := range images {
		fp := ImageFootprint(workloads[id], gap)
		out[id] = fp
		for _, loc := range fp.Top {
			locIDs = append(locIDs, loc.ID)
		}
	}
	if len(locIDs) == 0 {
		return out, nil
	}
	// Names are presentation: an unreadable name leaves the id shown.
	rows, err := l.repo.ByIDs(ctx, locIDs)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset list: location names unreadable; ids shown")
		return out, nil
	}
	byID := make(map[string]Asset, len(rows))
	for _, a := range rows {
		byID[a.ID] = a
	}
	for id, fp := range out {
		for i, loc := range fp.Top {
			if a, ok := byID[loc.ID]; ok {
				fp.Top[i].Name, fp.Top[i].Type = a.Name, a.Type
			}
		}
		out[id] = fp
	}
	return out, nil
}

// ResolveOwners is ResolveOwner for a page of assets in two batched reads:
// the defined_in edges of every asset without an owner tag, then the
// defining repos. An asset absent from the result was not resolved, which is
// unknown, never unowned. A failed read is an error.
func (s *Service) ResolveOwners(ctx context.Context, assets []Asset, tagKeys []string) (map[string]Ownership, error) {
	cfg, err := s.OwnerConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("ResolveOwners: %w", err)
	}
	tagKeys = cfg.Keys(tagKeys)
	out := make(map[string]Ownership, len(assets))
	var need []string
	for _, a := range assets {
		if v, _ := TagOwner(a, tagKeys); v != "" {
			out[a.ID] = canonicalOwner(ResolveOwnership(a, OwnershipEvidence{}, tagKeys), cfg)
			continue
		}
		need = append(need, a.ID)
	}
	if len(need) == 0 {
		return out, nil
	}
	edges, err := s.repo.EdgesOutBatch(ctx, need, EdgeTypeDefinedIn)
	if err != nil {
		return out, fmt.Errorf("ResolveOwners: defined_in: %w", err)
	}
	bySrc := map[string][]Edge{}
	for _, e := range edges {
		bySrc[e.SrcID] = append(bySrc[e.SrcID], e)
	}
	var repoIDs []string
	for _, a := range assets {
		if _, done := out[a.ID]; !done && !TagsUnknown(a) && (a.Type == "github_workflow" || a.Type == "github_app_token_scope") && a.Metadata["repo"] != "" {
			repoIDs = append(repoIDs, a.Metadata["repo"])
		}
	}
	for _, id := range need {
		if e, ok := BestDefiningEdge(bySrc[id]); ok {
			repoIDs = append(repoIDs, e.DstID)
		}
	}
	repos := map[string]Asset{}
	if len(repoIDs) > 0 {
		rows, err := s.repo.ByIDs(ctx, repoIDs)
		if err != nil {
			return out, fmt.Errorf("ResolveOwners: defining repos: %w", err)
		}
		for _, r := range rows {
			repos[r.ID] = r
		}
	}
	for _, a := range assets {
		if _, done := out[a.ID]; done {
			continue
		}
		out[a.ID] = canonicalOwner(ResolveOwnership(a, OwnershipEvidence{DefinedIn: bySrc[a.ID], Repos: repos}, tagKeys), cfg)
	}
	return out, nil
}

// Footprint reads where one package or container image is, as its list row
// shows it, for the single-asset read (MCP get_asset_context).
func (l *Lister) Footprint(ctx context.Context, a Asset) (Footprint, error) {
	if !hasFootprint(a.Type) {
		return Footprint{}, fmt.Errorf("Footprint: %w", ErrNoLocations)
	}
	fps, err := l.footprints(ctx, []Asset{a})
	if err != nil {
		return Footprint{}, fmt.Errorf("Footprint: %w", err)
	}
	return fps[a.ID], nil
}
