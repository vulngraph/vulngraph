package findingctx

import (
	"fmt"
	"slices"
	"strconv"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// An image finding's resource is the container image itself. The supply-chain
// lineage is read for package findings only, so an image's running and
// exposure lines come from the workloads its installs read lists as running
// it, never from a lineage that was not attempted.

// baseImageSource is the per-base root-cause finding's source: its resource is
// one representative image, and its metadata counts the whole group.
const baseImageSource = "base_image"

// runnerIDs lists the distinct workloads the installs read found running the
// images, in read order.
func runnerIDs(loc asset.Locations) []string {
	var ids []string
	for _, im := range loc.Images {
		for _, r := range im.Running {
			if !slices.Contains(ids, r.ID) {
				ids = append(ids, r.ID)
			}
		}
	}
	return ids
}

// runnerType is the asset type the installs read gives workload id.
func runnerType(loc asset.Locations, id string) string {
	for _, im := range loc.Images {
		for _, r := range im.Running {
			if r.ID == id {
				return r.Type
			}
		}
	}
	return ""
}

// runnersComplete reports that the installs read listed every workload
// running the images: no list stopped at its cap and no image's running state
// is unmeasured.
func runnersComplete(loc asset.Locations) bool {
	if loc.Truncated || loc.RunningTruncated || loc.RunningGap != "" {
		return false
	}
	for _, im := range loc.Images {
		if !im.RunningKnown || len(im.Running) < im.RunningCount {
			return false
		}
	}
	return true
}

// baseGroupCounts reads a base-image finding's group counts: the running
// images built on the base, the workloads running them and how many of those
// have a direct or modeled internet path. ok is false for any other
// finding, or when the counts are missing.
func baseGroupCounts(fc FindingContext) (images, workloads, exposed int, ok bool) {
	f := fc.Finding
	if f.Source != baseImageSource {
		return 0, 0, 0, false
	}
	var err error
	if images, err = strconv.Atoi(f.Metadata["running_images"]); err != nil || images <= 0 {
		return 0, 0, 0, false
	}
	if workloads, err = strconv.Atoi(f.Metadata["workloads"]); err != nil {
		return 0, 0, 0, false
	}
	if exposed, err = strconv.Atoi(f.Metadata["exposed_workloads"]); err != nil {
		return 0, 0, 0, false
	}
	return images, workloads, exposed, true
}

// listedNote says how many of the counted workloads the line links, when it
// links fewer than it counts: the links are capped at maxWhereLinks and, for a
// base-image finding, name only the representative image's workloads.
func listedNote(counted, listed int) string {
	switch {
	case listed >= counted:
		return ""
	case listed == 0:
		return " (none listed)"
	}
	return fmt.Sprintf(" (%d listed)", listed)
}

// workloadLinkCount counts the links that name a workload (an asset), so the
// listed count never includes a link of another kind.
func workloadLinkCount(links []WhereLink) int {
	n := 0
	for _, l := range links {
		if l.Kind == WhereLinkAsset {
			n++
		}
	}
	return n
}

// imageRunningLine is the image's running line. For an account-limited caller
// (scoped) the installs were read within its accounts, so a "no" is unknown: a
// workload in another account may run the image.
func imageRunningLine(fc FindingContext, scoped bool) WhereLine {
	l := imageRunningAnswer(fc)
	if scoped && l.State == WhereNo {
		return unknown("no workload in this credential's accounts runs it; " + lineageWithheld)
	}
	return l
}

func imageRunningAnswer(fc FindingContext) WhereLine {
	var links []WhereLink
	if fc.InstallsKnown && fc.Installs != nil {
		links = runningLinks(fc.Installs)
	}
	if images, workloads, _, ok := baseGroupCounts(fc); ok {
		// The title counts the group, so this line does too; the links are
		// the representative image's workloads, so the text says how many of
		// the counted ones are listed.
		return line(WhereYes, fmt.Sprintf("yes: %s %s built on this base, in %s%s",
			countNoun(images, false, "running image", "running images"), isAre(images),
			countNoun(workloads, false, "workload", "workloads"), listedNote(workloads, workloadLinkCount(links))), links...)
	}
	if !fc.InstallsKnown || fc.Installs == nil {
		return unknown("the workloads running it could not be read")
	}
	loc := fc.Installs
	running := 0
	for _, im := range loc.Images {
		running += im.RunningCount
	}
	if running > 0 {
		return line(WhereYes, fmt.Sprintf("yes: it runs in %s%s",
			countNoun(running, loc.RunningTruncated, "workload", "workloads"), listedNote(running, workloadLinkCount(links))), links...)
	}
	switch {
	case loc.RunningGap != "":
		return unknown(loc.RunningGap)
	case loc.RunningTruncated:
		return unknown("the workload read was cut short")
	case len(loc.Images) == 0:
		return unknown("the image was not found where it is installed")
	case !runnersComplete(*loc):
		return unknown("the workload read did not cover the image")
	}
	return line(WhereNo, "no: no workload runs it")
}

// imageExposureLine is an image's exposure: that of the workloads running it.
// A base-image finding counts the group's reachable workloads first.
// For an account-limited caller (scoped) a "no" is unknown: the workloads were
// read within its accounts, and one in another account may be exposed.
func imageExposureLine(fc FindingContext, scoped bool) WhereLine {
	l := imageExposureAnswer(fc)
	if scoped && fc.Finding.Source != baseImageSource {
		if direct := runnerExposureLine(fc); direct.State == WhereNo {
			l = direct
		}
	}
	if scoped && l.State == WhereNo {
		return unknown("no workload in this credential's accounts running it is internet-exposed; " + lineageWithheld)
	}
	return l
}

func imageExposureAnswer(fc FindingContext) WhereLine {
	own := runnerExposureLine(fc)
	direct := own.State == WhereYes
	if fc.Finding.Source == baseImageSource {
		if own.State != WhereYes && fc.Finding.Metadata[asset.MetaWorkloadExposed] == "true" {
			own = line(WhereYes, "yes: a workload running it has a direct or modeled internet path")
		}
		for _, factor := range fc.Factors {
			if own.State != WhereYes && factor.Source == "internet_reach" && factor.Points > 0 {
				own = line(WhereYes, "yes: a modeled internet path reaches this image")
			}
		}
		if own.State == WhereNo && (fc.Finding.Metadata[asset.MetaWorkloadExposed] != "false" || fc.Finding.Metadata[asset.MetaWorkloadReachMeasured] != "true") {
			own = unknown("a modeled internet path to the workloads has not been ruled out")
		}
	} else if own.State == WhereNo {
		own = unknown("a modeled internet path to the workloads has not been ruled out")
	}
	_, workloads, exposed, ok := baseGroupCounts(fc)
	if !ok {
		return own
	}
	if exposed > 0 && !direct {
		return line(WhereYes, fmt.Sprintf("yes: at least %d of the %s running an image on this base %s a direct or modeled internet path",
			exposed, countNoun(workloads, false, "workload", "workloads"), pluralWord(exposed, "has", "have")))
	}
	if own.State == WhereYes || own.State == WherePossible {
		return own
	}
	return unknown(fmt.Sprintf("no internet path was recorded for the %s running an image on this base, "+
		"but their exposure may be unmeasured; detailed exposure is graded only for this image's own workloads (%s)",
		countNoun(workloads, false, "workload", "workloads"), own.Text))
}

// runnerExposureLine grades the strongest exposure over the workloads the
// installs read lists as running the image.
func runnerExposureLine(fc FindingContext) WhereLine {
	if !fc.InstallsKnown || fc.Installs == nil {
		return unknown("the workloads running it could not be read, so their exposure is not known")
	}
	ids := runnerIDs(*fc.Installs)
	if len(ids) == 0 {
		return unknown("no workload is known to run it, so there is no workload exposure to grade")
	}
	if !fc.RunnerExposureKnown {
		return unknown("the internet exposure of the workloads running it could not be read")
	}
	var confirmed, possible []WhereLink
	unknownN := 0
	var why asset.ExposureUnknown
	whyType := ""
	for _, id := range ids {
		a, ok := fc.RunnerExposure[id]
		switch {
		case !ok:
			unknownN++
		case a.Tier == asset.PublicAccessConfirmed:
			confirmed = append(confirmed, assetLink(id, id))
		case a.Tier == asset.PublicAccessPossible:
			possible = append(possible, assetLink(id, id))
		case a.Tier != asset.PublicAccessNone:
			unknownN++
			if why == "" {
				why, whyType = a.Why, runnerType(*fc.Installs, id)
			}
		}
	}
	switch {
	case len(confirmed) > 0:
		return line(WhereYes, "yes: a workload running it is internet-exposed (confirmed)", confirmed...)
	case len(possible) > 0:
		return line(WherePossible, "possibly: a workload running it allows internet access, but no path is confirmed", possible...)
	case unknownN > 0:
		text := fmt.Sprintf("the exposure of %d of the %s running it is not known", unknownN, countNoun(len(ids), false, "workload", "workloads"))
		if why != "" {
			text += " (" + exposureUnknownReason(why, whyType) + ")"
		}
		return unknown(text)
	case !runnersComplete(*fc.Installs):
		return unknown(fmt.Sprintf("none of the %s read is internet-exposed, but not every workload running it was read",
			countNoun(len(ids), false, "workload", "workloads")))
	}
	return line(WhereNo, "no: no workload running it is internet-exposed")
}
