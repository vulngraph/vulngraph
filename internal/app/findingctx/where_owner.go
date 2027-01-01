package findingctx

import (
	"context"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// OwnerLink is the repository an owner routed through a defined_in claim came
// from: the claim asset.ResolveOwnership weighs (asset.BestDefiningEdge), with
// its confidence and how the claim was derived. The Where card's owner and
// origin lines both name it, so the owner never cites a repository the origin
// line does not show.
type OwnerLink struct {
	Repo       string
	Confidence string // high | medium | low
	Provenance string // the edge's derivation, "" when unrecorded
}

// ownerLink reads the defined_in claim behind a codeowners or iac owner. nil
// when the owner came from elsewhere, nothing is wired, no single repository
// holds the strongest claim, or the read failed (the owner line then names no
// repository rather than guessing one).
func (s *Service) ownerLink(ctx context.Context, f finding.Finding) (*OwnerLink, error) {
	if f.ResourceID == "" || f.ResourceType == "github_repo" ||
		f.OwnerSource != string(asset.OwnerSourceCodeowners) && f.OwnerSource != string(asset.OwnerSourceIaC) {
		return nil, nil
	}
	if (f.ResourceType == "github_workflow" || f.ResourceType == "github_app_token_scope") && f.Metadata["repo"] != "" {
		return &OwnerLink{Repo: f.Metadata["repo"], Confidence: f.OwnerConfidence, Provenance: "gh_workflow"}, nil
	}
	if s.ownership == nil {
		return nil, nil
	}
	edges, err := s.ownership.EdgesOut(ctx, f.ResourceID, asset.EdgeTypeDefinedIn)
	if err != nil {
		return nil, fmt.Errorf("ownerLink: %w", err)
	}
	e, ok := asset.BestDefiningEdge(edges)
	if !ok {
		return nil, nil
	}
	conf := e.Properties["confidence"]
	if conf != asset.OwnerConfidenceHigh && conf != asset.OwnerConfidenceMedium {
		conf = asset.OwnerConfidenceLow
	}
	return &OwnerLink{Repo: e.DstID, Confidence: conf, Provenance: e.Properties["provenance"]}, nil
}

func ownerLine(fc FindingContext) WhereLine {
	f := fc.Finding
	switch {
	case f.OwnerSource == "none":
		return unknown("unowned: no owner tag, CODEOWNERS rule or declaring repository names one")
	case f.OwnerTeam != "":
		text := ownerDisplay(f.OwnerTeam) + " (from " + ownerSourceWords(f, fc.OwnerLink)
		if f.OwnerConfidence != "" {
			text += ", " + f.OwnerConfidence + " confidence"
		}
		var links []WhereLink
		if l := fc.OwnerLink; l != nil {
			links = append(links, assetLink(l.Repo, l.Repo))
		}
		return line(WhereKnown, text+")", links...)
	case fc.Provenance.Owner != "" && fc.Provenance.Owner != "unknown":
		return line(WhereKnown, fc.Provenance.Owner+" (the resource's owner tag; not routed yet)")
	}
	return unknown("enrichment has not routed this finding to an owner yet")
}

func ownerDisplay(team string) string {
	if repo, ok := strings.CutPrefix(team, "repo:"); ok {
		return "repository " + repo
	}
	if strings.Contains(team, "@") {
		return team
	}
	return "@" + team
}

// ownerSourceWords says where the owner came from. An owner routed through a
// defined_in claim names that repository, and calls it the declaring one only
// when the claim is high confidence: a low-confidence mention (a file that
// names the resource) does not establish that the repository declares it.
func ownerSourceWords(f finding.Finding, link *OwnerLink) string {
	switch f.OwnerSource {
	case "tag":
		return "an owner tag on the resource"
	case string(asset.OwnerSourceCodeowners):
		if f.ResourceType == "github_repo" {
			return "the repository's own CODEOWNERS"
		}
		return "CODEOWNERS of " + linkedRepoWords(link)
	case string(asset.OwnerSourceIaC):
		return linkedRepoWords(link)
	case "":
		return "an unrecorded source"
	}
	return f.OwnerSource
}

func linkedRepoWords(link *OwnerLink) string {
	switch {
	case link == nil:
		return "a repository linked to it, which could not be read back"
	case link.Confidence == asset.OwnerConfidenceHigh:
		return link.Repo + ", the repository that declares it"
	}
	return link.Repo + ", linked to it at " + link.Confidence + " confidence, not established as the repository that declares it"
}

// ownerLinkOrigin is the origin line when the only repository named is the
// one an owner was routed through: declared when the claim is high
// confidence, otherwise a link the origin does not take for a declaration.
func ownerLinkOrigin(l OwnerLink) WhereLine {
	how := ownerProvenanceWords(l.Provenance, l.Repo)
	if l.Provenance == "" {
		how = "a link whose derivation is not recorded"
	}
	if l.Confidence == asset.OwnerConfidenceHigh {
		return line(WhereKnown, "declared in "+l.Repo+" ("+how+")", assetLink(l.Repo, l.Repo))
	}
	return line(WhereUnknown, fmt.Sprintf("unknown: %s is linked to it at %s confidence (%s), which does not establish that it declares it; no IaC state or deploy link names one",
		l.Repo, l.Confidence, how), assetLink(l.Repo, l.Repo))
}
