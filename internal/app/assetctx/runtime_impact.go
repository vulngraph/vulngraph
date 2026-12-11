package assetctx

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ImpactAssets is the asset reads the runtime impact join needs.
// asset.Service implements it.
type ImpactAssets interface {
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
	EdgesOutBatch(ctx context.Context, srcIDs []string, edgeType string) ([]asset.Edge, error)
}

// maxImpactImages bounds the images one page's impact reads.
const maxImpactImages = 10

// WithRuntimeImpact wires the join of runtime events to what they hit. It
// needs WithWorkloads for the findings and the exposure walk; without either,
// RuntimeImpact reports everything unknown.
func (s *Service) WithRuntimeImpact(a ImpactAssets) *Service {
	s.impact = a
	return s
}

// RuntimeImpact is what the graph holds about what an asset's runtime samples
// hit: the images the sampled containers run (from the inventory's container
// rows, never from a name the sensor sent), the open findings and known
// exploited ones on those images' packages, and the asset's internet
// exposure. It is a read-side view for people and assistants, shown beside
// the events; nothing scores or decides from it. Each part that cannot be read
// is unknown, never empty or none.
func (s *Service) RuntimeImpact(ctx context.Context, a asset.Asset, rules []runtimeevent.RuleSummary) runtimeevent.Impact {
	var out runtimeevent.Impact
	if s.impact == nil || s.workloads == nil {
		return out
	}
	out.Images, out.ImagesKnown, out.UnresolvedContainers, out.OmittedImages = s.impactImages(ctx, a, rules)
	if a.Type == "k8s_pod" || isWorkload(a) {
		info := map[string]any{}
		var pods []asset.Asset
		complete := true
		if isWorkload(a) {
			p, total, err := s.workloads.pods(ctx, a)
			pods, complete = p, err == nil && total <= len(p)
		}
		exposure(ctx, s.workloads.graph, a, pods, complete, info)
		out.ExposureKnown, _ = info["exposure_known"].(bool)
		out.InternetExposure, _ = info["internet_exposure"].(string)
	}
	return out
}

// impactImages resolves the sampled containers to the images they run and
// counts the open findings on each image's packages. It also returns how many
// sampled containers resolved to no image (not in the inventory, or stating
// no digest) and how many images past maxImpactImages are left out, so a
// short list is never read as all the containers run.
func (s *Service) impactImages(ctx context.Context, a asset.Asset, rules []runtimeevent.RuleSummary) ([]runtimeevent.ImageImpact, bool, int, int) {
	logger := log.FromContext(ctx)
	cluster := a.Region
	containers := map[string]bool{}
	for _, r := range rules {
		l := r.Latest
		if l.Namespace == "" || l.Pod == "" || l.Container == "" || cluster == "" {
			continue
		}
		containers[cluster+"/pod/"+l.Namespace+"/"+l.Pod+"/container/"+l.Container] = true
	}
	if len(containers) == 0 {
		return []runtimeevent.ImageImpact{}, true, 0, 0
	}
	rows, err := s.impact.ByIDs(ctx, slices.Sorted(maps.Keys(containers)))
	if err != nil {
		logger.Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: runtime impact container read failed")
		return nil, false, 0, 0
	}
	byImage := map[string]*runtimeevent.ImageImpact{}
	resolved := map[string]bool{}
	omitted := map[string]bool{}
	for _, c := range rows {
		d := c.Metadata["image_digest"]
		if !containers[c.ID] || c.Type != "container" || c.Region != cluster || !strings.HasPrefix(d, "sha256:") {
			continue
		}
		resolved[c.ID] = true
		id := "image/" + d
		m, ok := byImage[id]
		if !ok {
			if len(byImage) >= maxImpactImages {
				omitted[id] = true
				continue
			}
			m = &runtimeevent.ImageImpact{ImageID: id, Name: c.Metadata["image"]}
			byImage[id] = m
		}
		m.Containers = append(m.Containers, c.ID)
	}
	ids := slices.Sorted(maps.Keys(byImage))
	s.imageImpactFindings(ctx, ids, byImage)
	out := make([]runtimeevent.ImageImpact, 0, len(ids))
	for _, id := range ids {
		slices.Sort(byImage[id].Containers)
		out = append(out, *byImage[id])
	}
	return out, true, len(containers) - len(resolved), len(omitted)
}

// imageImpactFindings fills each image's open finding counts from the
// findings on its packages. An image over maxImagePackages, or any failed
// read, leaves FindingsKnown false.
func (s *Service) imageImpactFindings(ctx context.Context, ids []string, byImage map[string]*runtimeevent.ImageImpact) {
	if len(ids) == 0 || s.workloads.findings == nil {
		return
	}
	logger := log.FromContext(ctx)
	edges, err := s.impact.EdgesOutBatch(ctx, ids, "runs_package")
	if err != nil {
		logger.Warn().Err(err).Msg("assetctx: runtime impact package read failed")
		return
	}
	pkgs := map[string][]string{}
	for _, e := range edges {
		pkgs[e.SrcID] = append(pkgs[e.SrcID], e.DstID)
	}
	var want []string
	readable := map[string]bool{}
	for _, id := range ids {
		slices.Sort(pkgs[id])
		pkgs[id] = slices.Compact(pkgs[id])
		if len(pkgs[id]) > maxImagePackages {
			continue
		}
		readable[id] = true
		want = append(want, pkgs[id]...)
	}
	var fs []finding.Finding
	if len(want) > 0 {
		slices.Sort(want)
		fs, err = s.workloads.findings.ByResourceIDs(ctx, slices.Compact(want))
		if err != nil {
			logger.Warn().Err(err).Msg("assetctx: runtime impact findings read failed")
			return
		}
	}
	byPkg := map[string][]finding.Finding{}
	for _, f := range fs {
		if f.ResolvedAt.IsZero() || f.ResolvedAt.Year() <= 1970 {
			byPkg[f.ResourceID] = append(byPkg[f.ResourceID], f)
		}
	}
	for _, id := range ids {
		if !readable[id] {
			continue
		}
		m := byImage[id]
		m.FindingsKnown = true
		for _, p := range pkgs[id] {
			for _, f := range byPkg[p] {
				m.Open++
				switch f.Severity {
				case finding.SeverityCritical:
					m.Critical++
				case finding.SeverityHigh:
					m.High++
				}
				if f.KnownExploited {
					m.KnownExploited++
				}
			}
		}
	}
}
