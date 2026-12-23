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
	// RepoSBOMCoverage says how many repositories had their SBOM read: without
	// it a missing depends_on edge cannot be told from a repository never read.
	RepoSBOMCoverage(ctx context.Context) (asset.RepoSBOMCoverage, error)
}

type LineageRead string

const (
	LineageUnavailable LineageRead = "unavailable"
	LineageComplete    LineageRead = "complete"
	LineageTruncated   LineageRead = "truncated"
	// LineageUnknown: the depends_on edges were read, but the SBOMs of some
	// repositories (or of every one) were not, so the repositories listed may not
	// be all of them and an empty list is not a clean answer.
	LineageUnknown LineageRead = "unknown"
)

// SupplyChainPath traces recorded repository dependencies and deployments.
// WorkloadRead describes the repositories actually checked. A complete second
// read cannot fill gaps in a truncated first read. Neither read inspects workloads.
type SupplyChainPath struct {
	RepoIDs      []string
	Workloads    []WorkloadSummary
	RepoRead     LineageRead
	WorkloadRead LineageRead
	// SBOM is how many repositories had their SBOM read. It means something
	// only when SBOMKnown: otherwise the coverage read failed, and RepoRead is
	// LineageUnknown whatever the edges said.
	SBOM      asset.RepoSBOMCoverage
	SBOMKnown bool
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
	// A truncated read is already not a complete answer; the coverage read would
	// only add a query to a lookup that hit its cap.
	if path.RepoRead == LineageComplete {
		coverage, coverageErr := s.repoLineage.RepoSBOMCoverage(ctx)
		path.SBOM, path.SBOMKnown = coverage, coverageErr == nil
		if !path.sbomFullyRead() {
			path.RepoRead = LineageUnknown
		}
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

// sbomUnreadTolerance is the share of readable repository SBOMs, as 1 in N, that
// may be unread before the reasoning fingerprint treats the repository read as
// unknown. See fingerprintRepoRead.
//
// The tolerance has no time limit and does not tell a deferred repository from
// one that fails every sweep: coverage records only that a repository is
// unread, not why or for how long. A stable group of failing repositories at or
// under the tolerance therefore keeps a verdict reasoned at full coverage
// cached, while the narrative, which reads RepoRead and not this bucket, says
// unknown. The trade-off is deliberate: telling the two apart would need a
// per-repository failure age in the coverage read.
const sbomUnreadTolerance = 10

// fingerprintRepoRead is the repository read the reasoning fingerprint carries.
// RepoRead is estate-wide: every supply-chain finding shares it, so a single
// repository whose SBOM is deferred for a sweep would flip all of them from
// complete to unknown and send each back to the LLM. The narrative says exactly
// what was read; the fingerprint only changes when coverage is materially
// worse, which here means more than 1 readable SBOM in sbomUnreadTolerance
// unread (or no coverage at all).
func (p *SupplyChainPath) fingerprintRepoRead() LineageRead {
	if p.RepoRead == LineageUnknown && p.SBOMKnown && p.SBOM.Read > 0 && p.SBOM.Unread*sbomUnreadTolerance <= p.SBOM.Total() {
		return LineageComplete
	}
	return p.RepoRead
}

// notCoveredSentence names the repositories whose dependency graph is off:
// their dependencies are not covered, so they are never read as clean.
func (p *SupplyChainPath) notCoveredSentence() string {
	if !p.SBOMKnown || p.SBOM.NotEnabled == 0 {
		return ""
	}
	n := p.SBOM.NotEnabled
	return fmt.Sprintf(" %d %s no dependency graph and %s not covered.", n, countNoun(int(n), "repository has", "repositories have"), countNoun(int(n), "is", "are"))
}

// sbomFullyRead reports whether every repository expected to have an SBOM had
// it read. No repositories at all is no coverage, not full coverage.
func (p *SupplyChainPath) sbomFullyRead() bool {
	return p.SBOMKnown && p.SBOM.Read > 0 && p.SBOM.Unread == 0
}

// coverageSentence says how much of the estate's SBOMs stand behind the
// repository list.
func (p *SupplyChainPath) coverageSentence() string {
	switch {
	case !p.SBOMKnown:
		return "Repository SBOM coverage could not be read, so other repositories may also depend on it."
	case p.SBOM.Read == 0:
		return "No repository SBOM has been read, so other repositories may also depend on it."
	}
	return fmt.Sprintf("Only %d of %d repository SBOMs were read, so other repositories may also depend on it.", p.SBOM.Read, p.SBOM.Total())
}

// Summary is the evidence statement shared by the human narrative and the
// reasoning prompt. Counts describe only the observed endpoints.
func (p *SupplyChainPath) Summary() string {
	if p == nil || (p.RepoRead != LineageComplete && p.RepoRead != LineageTruncated && p.RepoRead != LineageUnknown) {
		return "Repository deployment lineage is unavailable."
	}
	var parts []string
	if n := len(p.RepoIDs); n > 0 {
		parts = append(parts, fmt.Sprintf("Repository SBOMs link this package to %d distinct %s.", n, countNoun(n, "repository", "repositories")))
	} else if p.RepoRead == LineageUnknown {
		return "No repository dependency link was found, but that is unknown rather than clean. " + p.coverageSentence() + p.notCoveredSentence()
	} else if p.RepoRead == LineageComplete {
		return "No repository dependency link was found for this package among the repositories whose SBOM was read." + p.notCoveredSentence()
	}
	if p.RepoRead == LineageUnknown {
		parts = append(parts, p.coverageSentence())
	}
	if s := strings.TrimSpace(p.notCoveredSentence()); s != "" {
		parts = append(parts, s)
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
