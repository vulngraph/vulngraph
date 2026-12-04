package respond

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// RepositoryLineage reads distinct typed endpoints with a one-row truncation
// witness. asset.Service enforces the limits in ClickHouse.
type RepositoryLineage interface {
	LineageSources(ctx context.Context, ids []string, edgeType string, limit int) ([]asset.Edge, bool, error)
	LineageTargets(ctx context.Context, ids []string, edgeType string, limit int) ([]asset.Edge, bool, error)
}

type LineageRead string

const (
	LineageUnavailable LineageRead = "unavailable"
	LineageComplete    LineageRead = "complete"
	LineageTruncated   LineageRead = "truncated"
)

// SupplyChainPath traces recorded repository dependencies and deployments.
// WorkloadRead describes the repositories actually checked. A complete second
// read cannot fill gaps in a truncated first read. Neither read inspects workloads.
type SupplyChainPath struct {
	RepoIDs      []string
	Workloads    []WorkloadSummary
	RepoRead     LineageRead
	WorkloadRead LineageRead
}

func (s *Service) buildSupplyChainPath(ctx context.Context, packageID string) *SupplyChainPath {
	path := &SupplyChainPath{RepoRead: LineageUnavailable, WorkloadRead: LineageUnavailable}
	if s.repoLineage == nil || packageID == "" {
		return path
	}
	repos, truncated, err := s.repoLineage.LineageSources(ctx, []string{packageID}, "depends_on", maxRepos)
	if err != nil {
		return path
	}
	path.RepoRead = LineageComplete
	if truncated {
		path.RepoRead = LineageTruncated
	}
	seen := map[string]bool{}
	for _, e := range repos {
		if e.SrcType == "github_repo" && e.SrcID != "" && !seen[e.SrcID] {
			path.RepoIDs = append(path.RepoIDs, e.SrcID)
			seen[e.SrcID] = true
		}
	}
	sort.Strings(path.RepoIDs)
	if len(path.RepoIDs) == 0 {
		path.WorkloadRead = LineageComplete
		return path
	}
	targets, truncated, err := s.repoLineage.LineageTargets(ctx, path.RepoIDs, "deploys_to", maxWorkloads)
	if err != nil {
		return path
	}
	path.WorkloadRead = LineageComplete
	if truncated {
		path.WorkloadRead = LineageTruncated
	}
	types := map[string]string{}
	for _, e := range targets {
		if e.DstID == "" {
			continue
		}
		if typ, found := types[e.DstID]; found && typ != e.DstType {
			types[e.DstID] = "unknown"
		} else {
			types[e.DstID] = e.DstType
		}
	}
	for id, typ := range types {
		path.Workloads = append(path.Workloads, WorkloadSummary{ID: id, Type: typ})
	}
	sort.Slice(path.Workloads, func(i, j int) bool { return path.Workloads[i].ID < path.Workloads[j].ID })
	return path
}

// Summary is the evidence statement shared by the human narrative and the
// reasoning prompt. Counts describe only the observed endpoints.
func (p *SupplyChainPath) Summary() string {
	if p == nil || (p.RepoRead != LineageComplete && p.RepoRead != LineageTruncated) {
		return "Repository deployment lineage is unavailable."
	}
	var parts []string
	if n := len(p.RepoIDs); n > 0 {
		parts = append(parts, fmt.Sprintf("Repository SBOMs link this package to %d distinct %s.", n, countNoun(n, "repository", "repositories")))
	} else if p.RepoRead == LineageComplete {
		return "No repository dependency link was found for this package in the graph."
	}
	if p.RepoRead == LineageTruncated {
		parts = append(parts, "The repository lookup was truncated.")
	}
	if n := len(p.Workloads); n > 0 {
		parts = append(parts, fmt.Sprintf("Deployment links from the repositories checked lead to %d distinct %s. Runtime package presence needs separate evidence.", n, countNoun(n, "workload", "workloads")))
	} else if p.WorkloadRead == LineageComplete {
		parts = append(parts, "No workload deployment link was found for the repositories checked.")
	}
	switch p.WorkloadRead {
	case LineageTruncated:
		parts = append(parts, "The workload lookup was truncated.")
	case LineageComplete:
	default:
		parts = append(parts, "Workload deployment evidence is unavailable.")
	}
	return strings.Join(parts, " ")
}

func countNoun(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
