package findingctx

import (
	"fmt"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// packageOriginLine names the repositories linked to an image, or that
// depend on the package, from the reads already made.
func packageOriginLine(fc FindingContext, kind string, scoped bool) WhereLine {
	if fc.InstallsKnown && fc.Installs != nil {
		var parts, seen []string
		var links []WhereLink
		for _, im := range fc.Installs.Images {
			for _, o := range im.Owners {
				name := o.Name
				if name == "" {
					name = o.ID
				}
				if o.ID == "" || slices.Contains(seen, name) {
					continue
				}
				seen = append(seen, name)
				links = append(links, assetLink(name, o.ID))
				how := ownerProvenanceWords(o.Provenance, name)
				if o.Commit != "" {
					how += ", commit " + o.Commit[:min(len(o.Commit), 12)]
				}
				if o.OCISource == "agrees" {
					how += ", which the image's OCI source annotation also names"
				}
				if o.Confidence != "" {
					how += "; " + o.Confidence + " confidence"
				}
				parts = append(parts, name+" ("+how+")")
			}
		}
		if len(parts) > 0 {
			return line(WhereKnown, "linked to "+listSome(parts), links...)
		}
		if fc.Installs.OwnersWithheld {
			return unknown("repositories belong to no account, so a credential limited to some accounts is not shown them")
		}
	}
	if scoped {
		return unknown(lineageWithheld)
	}
	if kind == WhereKindImage {
		if fc.InstallsKnown {
			if fc.Installs != nil {
				for _, im := range fc.Installs.Images {
					if im.OwnerReason != "" {
						return unknown(im.OwnerReason)
					}
				}
			}
			return unknown("no repository is linked to this container image")
		}
		return unknown("the container image's source repository could not be read")
	}
	sc := fc.SupplyChain
	if sc == nil {
		return unknown("the repositories that depend on it could not be read")
	}
	if len(sc.RepoIDs) > 0 {
		links := make([]WhereLink, 0, maxWhereLinks)
		for _, r := range sc.RepoIDs[:min(len(sc.RepoIDs), maxWhereLinks)] {
			links = append(links, assetLink(r, r))
		}
		return line(WhereKnown, fmt.Sprintf("%s %s on it: %s (from their SBOMs)", countNoun(len(sc.RepoIDs), false, "repository", "repositories"), pluralWord(len(sc.RepoIDs), "depends", "depend"), listSome(sc.RepoIDs)), links...)
	}
	if sc.SBOMKnown && sc.SBOM.Unread > 0 && sc.SBOM.Read == 0 {
		return unknown(fmt.Sprintf("no repository SBOM has been read (%d unread), and no image is linked to a repository", sc.SBOM.Unread))
	}
	if sc.RepoRead != respond.LineageComplete {
		return unknown("not every repository SBOM was read, and no image is linked to a repository")
	}
	return unknown("no repository depends on it, and no image is linked to a repository")
}
