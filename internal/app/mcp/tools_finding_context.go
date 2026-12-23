package mcp

import (
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// maxContextLineage bounds the repository and workload ids listed in
// supply_chain; repository_lineage counts them all.
const maxContextLineage = 25

// maxContextNotes and maxContextCodeLinks bound the notes and code links one
// finding's context lists, newest notes first, so its context fits under
// maxResultBytes with every other list at its own bound.
const (
	maxContextNotes     = 5
	maxContextCodeLinks = 10
	// The blast graph lists are bounded tighter than the finding page's: the
	// seed and the next highest-risk assets, and the edges among them.
	maxContextGraphAssets = 20
	maxContextGraphEdges  = 40
)

// findingContextResult is get_finding_context's result: the snake_case shape of
// GET /api/findings/{id}, plus the CVE context, the execution-identity chain
// and the supply-chain ids the finding page reads elsewhere, and the skills hint.
type findingContextResult struct {
	findingctx.Response
	CVE         *cveResult         `json:"cve,omitempty"`
	Identity    *identityResult    `json:"identity,omitempty"`
	SupplyChain *supplyChainResult `json:"supply_chain,omitempty"`
	// NotesTruncated and CodeLinksTruncated say the list holds only the first
	// maxContextNotes / maxContextCodeLinks; list_notes reads every note.
	NotesTruncated     bool     `json:"notes_truncated"`
	CodeLinksTruncated bool     `json:"code_links_truncated"`
	Skills             []string `json:"skills,omitempty"`
	SkillsKnown        *bool    `json:"skills_known,omitempty"`
}

// cveResult is the CVE context of a finding whose check is a CVE. epss is
// absent when epss_known is false: no score was read, which is not a 0%
// probability.
type cveResult struct {
	CVEID        string   `json:"cve_id"`
	EPSS         *float64 `json:"epss,omitempty"`
	EPSSKnown    bool     `json:"epss_known"`
	EPSSBand     string   `json:"epss_band,omitempty"`
	KEV          bool     `json:"kev"`
	FixedPackage string   `json:"fixed_package,omitempty"`
	FixedVersion string   `json:"fixed_version,omitempty"`
	Advisory     string   `json:"advisory,omitempty"`
}

type identityResult struct {
	ExecutesAs       string   `json:"executes_as,omitempty"`
	AttachedRoleIDs  []string `json:"attached_role_ids,omitempty"`
	FederatedRepoIDs []string `json:"federated_repo_ids,omitempty"`
}

// supplyChainResult names the repositories and workloads behind
// repository_lineage's counts, at most maxContextLineage of each.
type supplyChainResult struct {
	RepoIDs            []string            `json:"repo_ids"`
	RepoIDsTruncated   bool                `json:"repo_ids_truncated"`
	Workloads          []workloadResult    `json:"workloads"`
	WorkloadsTruncated bool                `json:"workloads_truncated"`
	Running            int                 `json:"running"`
	RepoRead           respond.LineageRead `json:"repo_read"`
	WorkloadRead       respond.LineageRead `json:"workload_read"`
}

type workloadResult struct {
	ID   string `json:"id"`
	Type string `json:"type,omitempty"`
}

func newFindingContextResult(fc findingctx.FindingContext) findingContextResult {
	out := findingContextResult{Response: findingctx.ToResponse(fc)}
	if len(out.Notes) > maxContextNotes {
		out.Notes, out.NotesTruncated = out.Notes[:maxContextNotes], true
	}
	if len(out.CodeLinks) > maxContextCodeLinks {
		out.CodeLinks, out.CodeLinksTruncated = out.CodeLinks[:maxContextCodeLinks], true
	}
	boundBlastGraph(&out)
	if c := fc.CVE; c != nil {
		out.CVE = &cveResult{
			CVEID: c.CVEID, EPSSKnown: c.EPSSKnown, EPSSBand: c.EPSSBand, KEV: c.KEV,
			FixedPackage: c.FixedPackage, FixedVersion: c.FixedVersion, Advisory: c.Advisory,
		}
		if c.EPSSKnown {
			epss := c.EPSS
			out.CVE.EPSS = &epss
		}
	}
	if id := fc.Identity; id != nil {
		out.Identity = &identityResult{ExecutesAs: id.ExecutesAsID, AttachedRoleIDs: id.AttachedRoleIDs, FederatedRepoIDs: id.FederatedRepoIDs}
	}
	if sc := fc.SupplyChain; sc != nil {
		repos := sc.RepoIDs[:min(len(sc.RepoIDs), maxContextLineage)]
		workloads := sc.Workloads[:min(len(sc.Workloads), maxContextLineage)]
		out.SupplyChain = &supplyChainResult{
			RepoIDs: append([]string{}, repos...), RepoIDsTruncated: len(sc.RepoIDs) > len(repos),
			Workloads: make([]workloadResult, len(workloads)), WorkloadsTruncated: len(sc.Workloads) > len(workloads),
			Running: sc.Running, RepoRead: sc.RepoRead, WorkloadRead: sc.WorkloadRead,
		}
		for i, w := range workloads {
			out.SupplyChain.Workloads[i] = workloadResult{ID: w.ID, Type: w.Type}
		}
	}
	return out
}

// boundBlastGraph keeps the seed and the highest-risk of the other graph
// assets, maxContextGraphAssets in all, and at most maxContextGraphEdges of the
// edges between them, setting the truncated flags; the totals still cover the
// whole walk.
func boundBlastGraph(out *findingContextResult) {
	b := &out.Blast
	listed := make(map[string]bool, len(b.GraphAssets))
	for _, a := range b.GraphAssets {
		listed[a.ID] = true
	}
	if len(b.GraphAssets) > 1 {
		// The seed is first; the rest go highest risk first, whatever the walk's size.
		rest := b.GraphAssets[1:]
		sort.SliceStable(rest, func(i, j int) bool { return rest[i].Score > rest[j].Score })
	}
	if len(b.GraphAssets) > maxContextGraphAssets {
		b.GraphAssets, b.GraphAssetsTruncated = b.GraphAssets[:maxContextGraphAssets], true
	}
	if len(b.GraphEdges) == 0 {
		return
	}
	kept := make(map[string]bool, len(b.GraphAssets))
	for _, a := range b.GraphAssets {
		kept[a.ID] = true
	}
	edges := b.GraphEdges[:0:0]
	for _, e := range b.GraphEdges {
		switch {
		case (listed[e.SrcID] && !kept[e.SrcID]) || (listed[e.DstID] && !kept[e.DstID]):
			// This bound removed an end. An edge to an asset the walk never
			// listed is passed on as the finding page has it, and is no cut.
			b.GraphEdgesTruncated = true
		case len(edges) == maxContextGraphEdges:
			b.GraphEdgesTruncated = true
		default:
			edges = append(edges, e)
		}
	}
	b.GraphEdges = edges
}
