package findingctx

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// maxWhereLinks bounds the pages one Where line points at.
const maxWhereLinks = 3

// buildWhere answers the finding page's first questions from the context
// already read: what is affected, where it is, whether it runs, what it
// exposes and reaches, and where it came from. Pure: every line is derived,
// and a line whose evidence is missing says unknown and why.
func buildWhere(fc FindingContext) Where {
	f := fc.Finding
	kind := whereKind(f)
	w := Where{
		Kind:        kind,
		What:        whatLine(f, kind),
		Location:    locationLine(fc, kind),
		Running:     runningLine(fc, kind),
		Exposure:    exposureLine(fc, kind),
		Blast:       blastLine(fc, kind),
		Origin:      originLine(fc, kind),
		Owner:       ownerLine(fc),
		Environment: environmentLine(fc),
		Fix:         fixLine(fc),
	}
	return w
}

// whereKind picks the evidence a finding's summary is built from.
func whereKind(f finding.Finding) string {
	switch {
	case f.Source == "iac" || f.Metadata["iac_file"] != "":
		return WhereKindIaC
	case f.Source == "ghas_secrets":
		return WhereKindSecret
	case f.ResourceType == "package" || strings.HasPrefix(f.ResourceID, "pkg:"):
		return WhereKindPackage
	case f.ResourceType == "container_image":
		return WhereKindImage
	case strings.HasPrefix(f.ResourceType, "github_"):
		return WhereKindGitHub
	}
	return WhereKindCloud
}

func line(state WhereState, text string, links ...WhereLink) WhereLine {
	if len(links) > maxWhereLinks {
		links = links[:maxWhereLinks]
	}
	return WhereLine{State: state, Text: text, Links: links}
}

func unknown(why string) WhereLine { return line(WhereUnknown, "unknown: "+why) }

func assetLink(label, id string) WhereLink {
	return WhereLink{Label: label, Kind: WhereLinkAsset, ID: id}
}

func resourceLinks(f finding.Finding) []WhereLink {
	if f.ResourceID == "" {
		return nil
	}
	return []WhereLink{assetLink(resourceLabel(f), f.ResourceID)}
}

func resourceLabel(f finding.Finding) string {
	if f.ResourceName != "" {
		return f.ResourceName
	}
	return f.ResourceID
}

func whatLine(f finding.Finding, kind string) WhereLine {
	switch kind {
	case WhereKindPackage:
		return line(WhereKnown, packageWhat(f), resourceLinks(f)...)
	case WhereKindIaC:
		what := typeNoun(f.Metadata["iac_asset_type"])
		if what == "" {
			what = "resource"
		}
		if r := f.Metadata["iac_resource"]; r != "" {
			what += " " + r
		}
		return line(WhereKnown, capitalize(what)+" declared in code", resourceLinks(f)...)
	case WhereKindSecret:
		return line(WhereKnown, "A leaked "+strings.TrimPrefix(f.Title, "Exposed secret: ")+" secret", resourceLinks(f)...)
	}
	if f.ResourceID == "" {
		return unknown("the finding names no resource")
	}
	return line(WhereKnown, capitalize(typeNoun(f.ResourceType))+" "+resourceLabel(f), resourceLinks(f)...)
}

func locationLine(fc FindingContext, kind string) WhereLine {
	f := fc.Finding
	switch kind {
	case WhereKindPackage, WhereKindImage:
		return installsLine(fc)
	case WhereKindIaC:
		where := "in repository " + f.ResourceID
		if file := f.Metadata["iac_file"]; file != "" {
			where += ", file " + file
			if l := f.Metadata["iac_line"]; l != "" {
				where += " line " + l
			}
		}
		return line(WhereKnown, where, resourceLinks(f)...)
	case WhereKindSecret:
		return line(WhereKnown, "in GitHub repository "+f.ResourceID, resourceLinks(f)...)
	case WhereKindGitHub:
		repo := githubRepoOf(f)
		if repo == "" {
			return line(WhereKnown, "on GitHub", resourceLinks(f)...)
		}
		where := "in GitHub repository " + repo
		if p := f.Metadata["workflow_path"]; p != "" {
			where += ", " + p
		}
		return line(WhereKnown, where, resourceLinks(f)...)
	}
	p := fc.Provenance
	region := p.Region
	if region == "" {
		region = f.Region
	}
	if p.AccountID == "" && region == "" {
		return unknown("the resource carries no account or region")
	}
	parts := []string{}
	if p.AccountID != "" {
		parts = append(parts, "in "+connectorWord(p.Connector)+"account "+p.AccountID)
	} else {
		parts = append(parts, "in an account the resource does not name")
	}
	if region == "global" {
		parts = append(parts, "global (not tied to a region)")
	} else if region != "" {
		parts = append(parts, region)
	}
	return line(WhereKnown, strings.Join(parts, ", "), resourceLinks(f)...)
}

// installsLine says which container images ship a package (or where an image
// is), from the locations read.
func installsLine(fc FindingContext) WhereLine {
	if !fc.InstallsKnown || fc.Installs == nil {
		return unknown("where it is installed could not be read")
	}
	loc := fc.Installs
	n := len(loc.Images)
	if n == 0 {
		if loc.OtherRunnersKnown && loc.OtherRunners > 0 {
			return line(WhereKnown, fmt.Sprintf("on %s that %s not container images", countNoun(loc.OtherRunners, loc.OtherRunnersAtLeast, "host or repository", "hosts or repositories"), isAre(loc.OtherRunners)))
		}
		return unknown("no container image or host in the inventory ships it")
	}
	links := make([]WhereLink, 0, maxWhereLinks)
	for _, im := range loc.Images[:min(n, maxWhereLinks)] {
		links = append(links, assetLink(imageLabel(im), im.ID))
	}
	text := "in " + countNoun(n, loc.Truncated, "container image", "container images")
	if fc.Finding.ResourceType == "container_image" {
		text = "a container image"
	}
	if repos := imageRepoSummary(loc.Images); repos != "" {
		text += " (" + repos + ")"
	}
	if accounts := loc.AccountIDs(); len(accounts) > 0 {
		text += " in " + pluralWord(len(accounts), "account ", "accounts ") + listSome(accounts)
	}
	if regions := imageRegions(loc.Images); len(regions) > 0 {
		text += ", " + listSome(regions)
	}
	if loc.OtherRunnersKnown && loc.OtherRunners > 0 {
		text += fmt.Sprintf(", and on %s", countNoun(loc.OtherRunners, loc.OtherRunnersAtLeast, "other host", "other hosts"))
	}
	return line(WhereKnown, text, links...)
}

var workloadTypes = map[string]bool{
	"ec2_instance": true, "lambda_function": true, "ecs_service": true, "ecs_task": true,
	"k8s_pod": true, "k8s_deployment": true, "k8s_statefulset": true, "k8s_daemonset": true, "k8s_job": true,
	"gce_instance": true, "cloudrun_service": true, "azure_vm": true, "vm": true,
}

func runningLine(fc FindingContext, kind string) WhereLine {
	f := fc.Finding
	switch kind {
	case WhereKindPackage, WhereKindImage:
		return installsRunningLine(fc)
	case WhereKindIaC:
		if !fc.CodeLinksKnown {
			return unknown("whether this declaration is deployed could not be read")
		}
		if len(fc.CodeLinks) == 0 {
			return unknown("it is declared in code, and no deployed resource is linked to the declaration")
		}
		links := make([]WhereLink, 0, maxWhereLinks)
		open := 0
		for _, l := range fc.CodeLinks {
			links = append(links, WhereLink{Label: l.Resource, Kind: WhereLinkFinding, ID: l.FindingID})
			if !l.Resolved {
				open++
			}
		}
		text := fmt.Sprintf("yes: deployed as %s", countNoun(len(fc.CodeLinks), false, "resource", "resources"))
		if open > 0 {
			text += fmt.Sprintf(", %d still with the same finding open", open)
		} else {
			text += ", where the same finding is resolved"
		}
		return line(WhereYes, text, links...)
	case WhereKindSecret:
		switch f.Metadata[finding.SecretValidityKey] {
		case finding.SecretValidityActive:
			return line(WhereYes, "yes: GitHub reports the secret still works")
		case finding.SecretValidityInactive:
			return line(WhereNo, "no: GitHub reports the secret no longer works")
		}
		return unknown("GitHub has not said whether the secret still works")
	case WhereKindGitHub:
		return line(WhereNotApplicable, "does not apply: a repository or workflow setting, not a running workload")
	}
	if fc.Provenance.AgeBucket == "stale" {
		return unknown("it was not seen in recent syncs, so it may be gone")
	}
	if !workloadTypes[f.ResourceType] {
		return line(WhereNotApplicable, "does not apply: "+article(typeNoun(f.ResourceType))+" is not a workload")
	}
	return line(WhereYes, "yes: it was present in the latest sync")
}

func installsRunningLine(fc FindingContext) WhereLine {
	sc := fc.SupplyChain
	if fc.InstallsKnown && fc.Installs != nil {
		loc := fc.Installs
		if running := loc.RunningImageCount(); running > 0 {
			return line(WhereYes, fmt.Sprintf("yes: %s of the images %s in workloads", countNoun(running, loc.RunningTruncated, "", ""), runRuns(running)), runningLinks(loc)...)
		}
		if sc != nil && sc.Running > 0 {
			return line(WhereYes, fmt.Sprintf("yes: %d %s it", sc.Running, pluralWord(sc.Running, "workload runs", "workloads run")), workloadLinks(sc)...)
		}
		switch {
		case loc.RunningGap != "":
			return unknown(loc.RunningGap)
		case loc.RunningTruncated:
			return unknown("the workload read was cut short")
		case len(loc.Images) == 0:
			return unknown("no container image ships it, so no workload is known to run it")
		case slices.ContainsFunc(loc.Images, func(im asset.InstalledImage) bool { return !im.RunningKnown }):
			return unknown("the workload read did not cover every image")
		case loc.Truncated:
			return unknown("only the first " + strconv.Itoa(len(loc.Images)) + " images were read, and none of them runs")
		}
		return line(WhereNo, "no: no workload runs any of these images")
	}
	if sc == nil {
		return unknown("where it runs could not be read")
	}
	switch sc.State() {
	case asset.DeployDeployed:
		return line(WhereYes, fmt.Sprintf("yes: %d %s it", sc.Running, pluralWord(sc.Running, "workload runs", "workloads run")), workloadLinks(sc)...)
	case asset.DeployAbsent:
		return line(WhereNo, "no: no workload runs it")
	}
	if sc.InventoryGap != "" {
		return unknown(sc.InventoryGap)
	}
	return unknown("no deployment of it was found")
}

func runningLinks(loc *asset.Locations) []WhereLink {
	var out []WhereLink
	for _, im := range loc.Images {
		for _, r := range im.Running {
			label := r.Name
			if label == "" {
				label = r.ID
			}
			out = append(out, assetLink(label, r.ID))
			if len(out) == maxWhereLinks {
				return out
			}
		}
	}
	return out
}

func workloadLinks(sc *respond.SupplyChainPath) []WhereLink {
	var out []WhereLink
	for _, w := range sc.Workloads[:min(len(sc.Workloads), maxWhereLinks)] {
		out = append(out, assetLink(w.ID, w.ID))
	}
	return out
}

func exposureLine(fc FindingContext, kind string) WhereLine {
	e := fc.Exposure
	f := fc.Finding
	publicNote := ""
	if e.PublicRepository {
		publicNote = "; its source code is public, which discloses it but is not internet exposure"
	}
	switch {
	case e.InternetFacing:
		return line(WhereYes, "yes: internet-exposed (confirmed)"+publicNote, resourceLinks(f)...)
	case transitivelyReachable(f):
		return line(WhereYes, "yes: reachable from an internet-exposed asset"+publicNote)
	case e.PossiblyExposed():
		return line(WhereUnknown, "possibly: its settings allow internet access, but no path is confirmed"+publicNote, resourceLinks(f)...)
	}
	if kind == WhereKindPackage || kind == WhereKindImage {
		sc := fc.SupplyChain
		if sc == nil || !sc.ExposureKnown {
			return unknown("no workload running it is known, so whether it is internet-exposed is not measured")
		}
		switch sc.ExposureTier {
		case asset.PublicAccessConfirmed:
			return line(WhereYes, "yes: a workload running it is internet-exposed", workloadLinks(sc)...)
		case asset.PublicAccessPossible:
			return line(WhereUnknown, "possibly: a workload running it allows internet access, but no path is confirmed", workloadLinks(sc)...)
		case asset.PublicAccessNone:
			return line(WhereNo, "no: no workload running it is internet-exposed")
		}
		return line(WhereYes, "yes: a modeled internet path reaches a workload running it")
	}
	switch kind {
	case WhereKindIaC:
		return unknown("it is code, not a deployed resource; exposure is measured on what is deployed")
	case WhereKindSecret:
		return line(WhereNotApplicable, "does not apply: a leaked secret is exposed to whoever can read the repository"+publicNote)
	}
	if e.Measured() {
		return line(WhereNo, "no: no internet exposure was found"+publicNote)
	}
	if !e.PeersKnown {
		return unknown("the exposure findings on the resource could not all be read" + publicNote)
	}
	return unknown(exposureUnknownReason(e.EdgeUnknown, f.ResourceType) + publicNote)
}

// exposureUnknownReason says in plain words why the exposure read has no answer.
func exposureUnknownReason(why asset.ExposureUnknown, resourceType string) string {
	switch why {
	case asset.ExposureUnknownNotInInventory:
		return "the resource is not in the inventory"
	case asset.ExposureUnknownNotEvaluated:
		return "no exposure rule covers this kind of resource (" + typeNoun(resourceType) + ")"
	case asset.ExposureUnknownClaimed:
		return "its own settings claim an exposure that no rule confirms"
	case asset.ExposureUnknownNoSweep:
		return "no recent correlation sweep has evaluated it"
	case asset.ExposureUnknownEphemeralGone:
		return "the workload is gone"
	case asset.ExposureUnknownNewAsset:
		return "it is new, and no sweep has evaluated it yet"
	case asset.ExposureUnknownRewritten:
		return "it changed after the last sweep, which has not evaluated it again"
	case asset.ExposureUnknownReadFailed:
		return "the exposure read failed"
	}
	return "its internet exposure was not read"
}

func blastLine(fc FindingContext, kind string) WhereLine {
	b := fc.Blast
	links := []WhereLink{}
	for _, a := range b.TopReachable {
		label := a.Name
		if label == "" {
			label = a.ID
		}
		links = append(links, assetLink(label, a.ID))
	}
	switch {
	case b.Known && b.Count > 0:
		text := "reaches " + countNoun(b.Count, b.LowerBound != "", "other asset", "other assets")
		if types := topTypes(b.ByType); types != "" {
			text += " (" + types + ")"
		}
		if b.LowerBound != "" {
			text += "; a lower bound: " + b.LowerBound
		}
		return line(WhereYes, text, links...)
	case b.Known:
		text := "no: reaches no other asset"
		if b.LowerBound != "" {
			text += "; a lower bound: " + b.LowerBound
		}
		return line(WhereNo, text)
	}
	why := b.UnmeasuredReason
	if why == "" {
		why = "the blast-radius walk failed"
	}
	if (kind == WhereKindPackage || kind == WhereKindImage) && fc.InstallsKnown && fc.Installs != nil && len(fc.Installs.Images) > 0 && fc.Finding.ResourceType != "container_image" {
		why += "; " + countNoun(len(fc.Installs.Images), fc.Installs.Truncated, "container image ships", "container images ship") + " it"
	}
	return unknown(why)
}

func originLine(fc FindingContext, kind string) WhereLine {
	f := fc.Finding
	p := fc.Provenance
	switch kind {
	case WhereKindIaC:
		return line(WhereKnown, "the repository's own code: "+f.ResourceID, resourceLinks(f)...)
	case WhereKindGitHub, WhereKindSecret:
		if repo := githubRepoOf(f); repo != "" {
			return line(WhereKnown, "the repository itself: "+repo, assetLink(repo, repo))
		}
	}
	if p.SourceRepo != "" {
		how := "the repository that deploys it"
		if p.SourceConfidence != "" {
			how += " (" + p.SourceConfidence + " confidence"
			if p.SourceReason != "" {
				how += ": " + p.SourceReason
			}
			how += ")"
		}
		return line(WhereKnown, p.SourceRepo+", "+how, assetLink(p.SourceRepo, p.SourceRepo))
	}
	if kind == WhereKindCloud {
		for _, l := range fc.CodeLinks {
			if l.Source != "iac" {
				continue
			}
			text := "declared in code in " + l.Repo
			if l.File != "" {
				text += ", file " + l.File
				if l.Line > 0 {
					text += " line " + strconv.Itoa(l.Line)
				}
			}
			return line(WhereKnown, text, assetLink(l.Repo, l.Repo), WhereLink{Label: "IaC finding", Kind: WhereLinkFinding, ID: l.FindingID})
		}
	}
	if p.SourceCandidates > 1 {
		return unknown(fmt.Sprintf("%d repositories link to it equally, so none is picked", p.SourceCandidates))
	}
	if kind == WhereKindPackage || kind == WhereKindImage {
		return packageOriginLine(fc)
	}
	return unknown("no repository is linked to it: no IaC state or deploy link names one")
}

// packageOriginLine names the repositories an image was built from, or that
// depend on the package, from the reads already made.
func packageOriginLine(fc FindingContext) WhereLine {
	if fc.InstallsKnown && fc.Installs != nil {
		var owners []string
		var links []WhereLink
		for _, im := range fc.Installs.Images {
			for _, o := range im.Owners {
				name := o.Name
				if name == "" {
					name = o.ID
				}
				if o.ID == "" || slices.Contains(owners, name) {
					continue
				}
				owners = append(owners, name)
				links = append(links, assetLink(name, o.ID))
			}
		}
		if len(owners) > 0 {
			return line(WhereKnown, "built from "+listSome(owners)+" (linked by the image's build provenance)", links...)
		}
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

func ownerLine(fc FindingContext) WhereLine {
	f := fc.Finding
	switch {
	case f.OwnerSource == "none":
		return unknown("unowned: no owner tag, CODEOWNERS rule or declaring repository names one")
	case f.OwnerTeam != "":
		text := ownerDisplay(f.OwnerTeam) + " (from " + ownerSourceWords(f.OwnerSource)
		if f.OwnerConfidence != "" {
			text += ", " + f.OwnerConfidence + " confidence"
		}
		return line(WhereKnown, text+")")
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

func ownerSourceWords(source string) string {
	switch source {
	case "tag":
		return "an owner tag on the resource"
	case "codeowners":
		return "CODEOWNERS of the declaring repository"
	case "iac":
		return "the repository that declares it"
	case "":
		return "an unrecorded source"
	}
	return source
}

func environmentLine(fc FindingContext) WhereLine {
	if env := fc.Finding.Environment; env != "" && env != string(asset.EnvUnknown) {
		return line(WhereKnown, env)
	}
	if c := fc.Provenance.Env; c.Env != "" && c.Env != asset.EnvUnknown {
		text := string(c.Env)
		if c.Source != "" {
			text += " (classified from " + c.Source + ")"
		}
		return line(WhereKnown, text)
	}
	return unknown("no environment tag or naming evidence")
}

func fixLine(fc FindingContext) WhereLine {
	f := fc.Finding
	if fix := firstSentence(f.Remediation); fix != "" {
		return line(WhereKnown, fix)
	}
	if c := fc.CVE; c != nil && c.FixedVersion != "" {
		pkg := c.FixedPackage
		if pkg == "" {
			pkg = f.ResourceName
		}
		return line(WhereKnown, "Upgrade "+pkg+" to "+c.FixedVersion+".")
	}
	return unknown("the source of this finding gave no fix")
}

// firstSentence is the first sentence of s, so the summary's fix is one line.
func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	for i := 0; i+1 < len(s); i++ {
		if (s[i] == '.' || s[i] == '!' || s[i] == '?') && (s[i+1] == ' ' || s[i+1] == '\n') {
			return s[:i+1]
		}
	}
	if j := strings.IndexByte(s, '\n'); j >= 0 {
		return strings.TrimSpace(s[:j])
	}
	return s
}

// githubRepoOf is the "org/name" a GitHub finding belongs to.
func githubRepoOf(f finding.Finding) string {
	if r := f.Metadata["repo"]; r != "" {
		return r
	}
	if f.ResourceType == "github_repo" || f.Source == "ghas_secrets" {
		return f.ResourceID
	}
	if repo, _, ok := strings.Cut(f.ResourceName, "/.github/"); ok {
		return repo
	}
	return ""
}

func countNoun(n int, atLeast bool, one, many string) string {
	s := strconv.Itoa(n)
	if atLeast {
		s = "at least " + s
	}
	if one == "" && many == "" {
		return s
	}
	return s + " " + pluralWord(n, one, many)
}

func pluralWord(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func isAre(n int) string { return pluralWord(n, "is", "are") }

func runRuns(n int) string { return pluralWord(n, "runs", "run") }
