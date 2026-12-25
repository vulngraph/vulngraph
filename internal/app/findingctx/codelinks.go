package findingctx

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// OwnershipEdges reads the defined_in edges Terraform state ownership draws
// from a live resource to the repository that declares it. asset.Service
// implements it.
type OwnershipEdges interface {
	EdgesOut(ctx context.Context, srcID, edgeType string) ([]asset.Edge, error)
	EdgesInto(ctx context.Context, dstID, edgeType string) ([]asset.Edge, error)
}

// ResourceFindings reads the findings stored on resources. finding.Service
// implements it.
type ResourceFindings interface {
	ByResourceIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// CodeLink is the other half of a code-to-cloud pair: the IaC finding that
// declares the misconfiguration a live finding reports, or the live finding
// on the resource an IaC finding declares. Both name the same check.
type CodeLink struct {
	FindingID string
	Source    string // "iac" or "cspm"
	Repo      string // the declaring repository
	Resource  string // the IaC resource key, or the live resource ID
	File      string
	Line      int
	Resolved  bool
}

// WithCodeLinks wires the code-to-cloud read. Without it CodeLinksKnown is false.
func (s *Service) WithCodeLinks(e OwnershipEdges, f ResourceFindings) *Service {
	s.ownership, s.resourceFindings = e, f
	return s
}

// codeLinks links f to the findings of the same check across a defined_in
// edge: a live (cspm) finding to the IaC findings in the repository whose
// Terraform state owns its resource, an IaC finding to the live findings on
// the resources that state names. A declaration is matched by its Terraform
// "<type>.<name>"; one repository declaring that address in several modules
// links to each. known is false when a read failed or nothing is wired.
func (s *Service) codeLinks(ctx context.Context, f finding.Finding) (links []CodeLink, known bool, err error) {
	if s.ownership == nil || s.resourceFindings == nil {
		return nil, false, nil
	}
	if f.CheckID == "" || (f.Source != "cspm" && f.Source != "iac") {
		return nil, true, nil
	}
	if f.Source == "cspm" {
		edges, err := s.ownership.EdgesOut(ctx, f.ResourceID, "defined_in")
		if err != nil {
			return nil, false, fmt.Errorf("codeLinks: %w", err)
		}
		addrs := map[string]map[string]bool{} // repo → addresses
		var repos []string
		for _, e := range edges {
			if e.DstType != "github_repo" || e.Properties["address"] == "" || asset.IsIdentifierMention(e) {
				continue
			}
			if addrs[e.DstID] == nil {
				addrs[e.DstID] = map[string]bool{}
				repos = append(repos, e.DstID)
			}
			addrs[e.DstID][e.Properties["address"]] = true
		}
		if len(repos) == 0 {
			return nil, true, nil
		}
		found, err := s.resourceFindings.ByResourceIDs(ctx, repos)
		if err != nil {
			return nil, false, fmt.Errorf("codeLinks: %w", err)
		}
		for _, c := range found {
			if c.Source == "iac" && c.CheckID == f.CheckID && addrs[c.ResourceID][declaredAddress(c.Metadata["iac_resource"])] {
				line, _ := strconv.Atoi(c.Metadata["iac_line"])
				links = append(links, CodeLink{FindingID: c.ID, Source: c.Source, Repo: c.ResourceID,
					Resource: c.Metadata["iac_resource"], File: c.Metadata["iac_file"], Line: line, Resolved: c.Resolved()})
			}
		}
		return links, true, nil
	}

	addr := declaredAddress(f.Metadata["iac_resource"])
	if addr == "" {
		return nil, true, nil
	}
	edges, err := s.ownership.EdgesInto(ctx, f.ResourceID, "defined_in")
	if err != nil {
		return nil, false, fmt.Errorf("codeLinks: %w", err)
	}
	var live []string
	for _, e := range edges {
		if e.Properties["address"] == addr && !asset.IsIdentifierMention(e) {
			live = append(live, e.SrcID)
		}
	}
	if len(live) == 0 {
		return nil, true, nil
	}
	found, err := s.resourceFindings.ByResourceIDs(ctx, live)
	if err != nil {
		return nil, false, fmt.Errorf("codeLinks: %w", err)
	}
	for _, c := range found {
		if c.Source == "cspm" && c.CheckID == f.CheckID {
			links = append(links, CodeLink{FindingID: c.ID, Source: c.Source, Repo: f.ResourceID, Resource: c.ResourceID, Resolved: c.Resolved()})
		}
	}
	return links, true, nil
}

// declaredAddress reduces an IaC resource key ("modules/db/aws_db_instance.db",
// "module.net.aws_security_group.web[0]") to the "<type>.<name>" the state
// ownership edge records. A manifest or Dockerfile key has none.
func declaredAddress(key string) string {
	if key == "" || strings.Contains(key, "#") {
		return ""
	}
	key = key[strings.LastIndex(key, "/")+1:]
	if i := strings.LastIndexByte(key, '['); i >= 0 && strings.HasSuffix(key, "]") {
		key = key[:i]
	}
	parts := strings.Split(key, ".")
	if len(parts) < 2 {
		return ""
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}
