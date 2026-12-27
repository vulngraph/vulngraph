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
//
// scoped is an account-limited caller. The supply-chain lineage is read
// estate-wide, and repositories belong to no account, so for such a caller
// every line the lineage alone would answer is withheld (defence in depth:
// the install locations are already read within its accounts).
func buildWhere(fc FindingContext, scoped bool) Where {
	f := fc.Finding
	kind := whereKind(f)
	if scoped {
		fc.SupplyChain = nil
	}
	w := Where{
		Kind:        kind,
		What:        whatLine(f, kind),
		Location:    locationLine(fc, kind),
		Running:     runningLine(fc, kind, scoped),
		Exposure:    exposureLine(fc, kind, scoped),
		Blast:       blastLine(fc, kind),
		Origin:      originLine(fc, kind, scoped),
		Owner:       ownerLine(fc),
		Environment: environmentLine(fc),
		Fix:         fixLine(fc),
	}
	return w
}

// lineageWithheld is why a scoped caller is not shown a lineage answer.
const lineageWithheld = "the estate-wide lineage is not shown to a credential limited to some accounts"

// whereKind picks the evidence a finding's summary is built from.
func whereKind(f finding.Finding) string {
	switch {
	case f.Source == "iac" || f.Metadata["iac_file"] != "":
		return WhereKindIaC
	case f.Source == "ghas_secrets":
		return WhereKindSecret
	case f.Source == "ghas_code_scanning" || f.Type == "code_vulnerability":
		return WhereKindCode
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
	case WhereKindCode:
		return line(WhereKnown, "A flaw in source code: "+f.Title, resourceLinks(f)...)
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
	case WhereKindSecret, WhereKindCode:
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

func runningLine(fc FindingContext, kind string, scoped bool) WhereLine {
	f := fc.Finding
	switch kind {
	case WhereKindPackage, WhereKindImage:
		if kind == WhereKindImage && fc.SupplyChain == nil {
			return imageRunningLine(fc, scoped)
		}
		return installsRunningLine(fc, scoped)
	case WhereKindIaC:
		if !fc.CodeLinksKnown {
			return unknown("whether this declaration is deployed could not be read")
		}
		if len(fc.CodeLinks) == 0 {
			return unknown("it is declared in code, and no live finding of the same check is linked to a resource it declares")
		}
		links := make([]WhereLink, 0, maxWhereLinks)
		open := 0
		for _, l := range fc.CodeLinks {
			links = append(links, WhereLink{Label: l.Resource, Kind: WhereLinkFinding, ID: l.FindingID})
			if !l.Resolved {
				open++
			}
		}
		text := fmt.Sprintf("yes: deployed; %s of the same check %s on resources it declares, %d open",
			countNoun(len(fc.CodeLinks), false, "live finding", "live findings"), pluralWord(len(fc.CodeLinks), "is", "are"), open)
		return line(WhereYes, text, links...)
	case WhereKindSecret:
		switch f.Metadata[finding.SecretValidityKey] {
		case finding.SecretValidityActive:
			return line(WhereYes, "yes: GitHub reports the secret still works")
		case finding.SecretValidityInactive:
			return line(WhereNo, "no: GitHub reports the secret no longer works")
		}
		return unknown("GitHub has not said whether the secret still works")
	case WhereKindCode:
		return unknown("the alert is in source code, and no deployed workload is linked to that code")
	case WhereKindGitHub:
		return line(WhereNotApplicable, "does not apply: a repository or workflow setting, not a running workload")
	}
	return cloudRunningLine(fc)
}

// cloudRunningLine says whether a cloud resource runs, only from its own run
// state; presence in the inventory alone is never "running".
func cloudRunningLine(fc FindingContext) WhereLine {
	f := fc.Finding
	present := fc.Provenance.AgeBucket == "new" || fc.Provenance.AgeBucket == "established"
	switch {
	case fc.Provenance.AgeBucket == "stale":
		return unknown("it was not seen in recent syncs, so it may be gone")
	case !workloadTypes[f.ResourceType]:
		text := "does not apply: " + article(typeNoun(f.ResourceType)) + " is not a workload"
		if present {
			text += "; it is present in the inventory"
		}
		return line(WhereNotApplicable, text)
	case !present:
		return unknown("when it was last seen is not known")
	}
	rt := fc.SeedRuntime
	num := func(k string) (int, bool) {
		n, err := strconv.Atoi(rt[k])
		return n, err == nil
	}
	switch f.ResourceType {
	case "ec2_instance", "gce_instance", "azure_vm", "vm":
		switch st := strings.ToLower(rt["state"]); st {
		case "running":
			return line(WhereYes, "yes: the instance state is running")
		case "stopped", "stopping", "terminated", "shutting-down", "suspended", "deallocated":
			return line(WhereNo, "no: the instance state is "+st)
		case "":
		default:
			return unknown("the instance state is " + st)
		}
	case "k8s_pod":
		switch ph := rt["phase"]; ph {
		case "Running":
			return line(WhereYes, "yes: the pod phase is Running")
		case "Succeeded", "Failed":
			return line(WhereNo, "no: the pod has finished ("+ph+")")
		case "":
		default:
			return unknown("the pod phase is " + ph)
		}
	case "k8s_deployment", "k8s_statefulset":
		want, okW := num("replicas")
		avail, okA := num("available_replicas")
		switch {
		case okW && want == 0:
			return line(WhereNo, "no: it is scaled to zero replicas")
		case okA && avail > 0:
			return line(WhereYes, fmt.Sprintf("yes: %d of %s available", avail, countNoun(want, false, "replica", "replicas")))
		case okA && okW:
			// Pods may run without being ready: wanted but not available is no answer.
			return unknown(fmt.Sprintf("none of its %s is ready; whether its pods run is not known", countNoun(want, false, "replica", "replicas")))
		}
	case "k8s_daemonset":
		want, okW := num("desired_scheduled")
		avail, okA := num("available_replicas")
		switch {
		case okW && want == 0:
			return line(WhereNo, "no: it is scheduled on no node")
		case okA && avail > 0:
			return line(WhereYes, fmt.Sprintf("yes: %s available", countNoun(avail, false, "pod", "pods")))
		case okA && okW:
			return unknown(fmt.Sprintf("none of its %s is ready; whether its pods run is not known", countNoun(want, false, "scheduled pod", "scheduled pods")))
		}
	case "k8s_job":
		active, okA := num("active")
		done, okS := num("succeeded")
		switch {
		case okA && active > 0:
			return line(WhereYes, fmt.Sprintf("yes: %s active", countNoun(active, false, "pod", "pods")))
		case okA && okS && done > 0:
			return line(WhereNo, "no: the job has finished")
		}
	case "ecs_service":
		if want, ok := num("desired_count"); ok && want == 0 {
			return line(WhereNo, "no: its desired task count is zero")
		}
	}
	return unknown("it is present in the inventory, but no run state is recorded for it")
}

func installsRunningLine(fc FindingContext, scoped bool) WhereLine {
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
		case slices.ContainsFunc(loc.Images, func(im asset.InstalledImage) bool { return !im.RunningKnown }):
			return unknown("the workload read did not cover every image")
		case loc.Truncated:
			return unknown("only the first " + strconv.Itoa(len(loc.Images)) + " images were read, and none of them runs")
		case !loc.OtherRunnersKnown:
			return unknown("no image runs, but hosts that run it without an image were not read")
		case loc.OtherRunners > 0:
			return unknown(fmt.Sprintf("no image runs, and whether the %s that %s it without an image %s it is not known",
				countNoun(loc.OtherRunners, loc.OtherRunnersAtLeast, "host", "hosts"), pluralWord(loc.OtherRunners, "has", "have"), runRuns(loc.OtherRunners)))
		case scoped:
			return unknown("no image in this credential's accounts runs; " + lineageWithheld)
		case sc == nil:
			return unknown("no image runs, but the deployment lineage could not be read")
		case sc.State() != asset.DeployAbsent:
			if sc.InventoryGap != "" {
				return unknown("no image runs, but " + sc.InventoryGap)
			}
			return unknown("no image runs, but its deploy state is " + string(sc.State()))
		case len(loc.Images) == 0:
			return line(WhereNo, "no: no container image ships it, and no workload runs it")
		}
		return line(WhereNo, "no: no workload runs any of these images")
	}
	if scoped {
		return unknown("where it is installed could not be read, and " + lineageWithheld)
	}
	if sc == nil {
		return unknown("neither its install locations nor its deployment lineage could be read")
	}
	switch sc.State() {
	case asset.DeployDeployed:
		return line(WhereYes, fmt.Sprintf("yes: %d %s it", sc.Running, pluralWord(sc.Running, "workload runs", "workloads run")), workloadLinks(sc)...)
	case asset.DeployAbsent:
		return unknown("no workload runs it per its lineage, but its install locations could not be read")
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

func exposureLine(fc FindingContext, kind string, scoped bool) WhereLine {
	e := fc.Exposure
	f := fc.Finding
	publicNote := ""
	if e.PublicRepository {
		publicNote = "; its source code is public, which discloses it but is not internet exposure"
	}
	if kind == WhereKindIaC || kind == WhereKindCode {
		// The exposure flags describe the repository node, not the code's
		// deployment, so they answer nothing here either way.
		return unknown("it is code, not a deployed resource; exposure is measured on what is deployed" + publicNote)
	}
	shipped := kind == WhereKindPackage || kind == WhereKindImage
	if shipped && !scoped {
		// The workloads' graded tier is the package's exposure. The must-fix
		// reason's modeled path may rest on a possible-tier entry alone, so it
		// never outranks a tier the lineage read found.
		if l, ok := workloadExposureLine(fc.SupplyChain); ok {
			return l
		}
	}
	switch {
	case e.ObservedPublicAccess():
		return line(WhereYes, "yes: internet-exposed (confirmed)"+publicNote, resourceLinks(f)...)
	case transitivelyReachable(f):
		return line(WhereYes, "yes: reachable from an internet-exposed asset"+publicNote)
	case e.InternetFacing && e.PossiblyExposed():
		return line(WherePossible, "possibly: a finding reports a public endpoint or grant, but its exposure is graded possible, not confirmed"+publicNote, resourceLinks(f)...)
	case e.PossiblyExposed():
		return line(WherePossible, "possibly: its settings allow internet access, but no path is confirmed"+publicNote, resourceLinks(f)...)
	}
	if kind == WhereKindImage && fc.SupplyChain == nil {
		// No lineage is read for an image finding: its exposure is that of
		// the workloads its installs read found running it.
		return imageExposureLine(fc, scoped)
	}
	if shipped {
		sc := fc.SupplyChain
		switch {
		case scoped:
			return unknown(lineageWithheld)
		case sc == nil:
			return unknown("the deployment lineage could not be read, so the workloads running it are not known")
		case !sc.ExposureKnown && sc.State() == asset.DeployUnknown:
			return unknown("where it runs is unknown, so whether it is internet-exposed is not measured")
		case !sc.ExposureKnown:
			return unknown("the internet exposure of the workloads running it was not read")
		}
		return line(WhereYes, "yes: a modeled internet path reaches a workload running it")
	}
	switch kind {
	case WhereKindSecret:
		return line(WhereNotApplicable, "does not apply: a leaked secret is exposed to whoever can read the repository"+publicNote)
	}
	switch e.MemberTier {
	case asset.PublicAccessConfirmed:
		return line(WhereYes, "yes: a resource in the group is internet-exposed (confirmed)"+publicNote, memberLinks(e)...)
	case asset.PublicAccessPossible:
		text := "possibly: a resource in the group allows internet access, but no path is confirmed"
		if !e.MemberComplete {
			text = "possibly: a resource in the group allows internet access (not every member was read)"
		}
		return line(WherePossible, text+publicNote, memberLinks(e)...)
	}
	if e.Measured() {
		return line(WhereNo, "no: no internet exposure was found"+publicNote)
	}
	if !e.PeersKnown {
		return unknown("the exposure findings on the resource could not all be read" + publicNote)
	}
	return unknown(exposureUnknownReason(e.EdgeUnknown, f.ResourceType) + publicNote)
}

func memberLinks(e respond.ExposureFlags) []WhereLink {
	out := make([]WhereLink, 0, len(e.MemberExposed))
	for _, id := range e.MemberExposed {
		out = append(out, assetLink(id, id))
	}
	return out
}

// workloadExposureLine is a package's or image's exposure from the tier the
// lineage read graded the workloads running it; false when it graded none
// (unread, or only the modeled path).
func workloadExposureLine(sc *respond.SupplyChainPath) (WhereLine, bool) {
	if sc == nil || !sc.ExposureKnown {
		return WhereLine{}, false
	}
	switch sc.ExposureTier {
	case asset.PublicAccessConfirmed:
		return line(WhereYes, "yes: a workload running it is internet-exposed", workloadLinks(sc)...), true
	case asset.PublicAccessPossible:
		return line(WherePossible, "possibly: a workload running it allows internet access, but no path is confirmed", workloadLinks(sc)...), true
	case asset.PublicAccessNone:
		return line(WhereNo, "no: no workload running it is internet-exposed"), true
	}
	return WhereLine{}, false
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
	case b.Known && b.LowerBound != "":
		// As findingSignals.emptyBlastText: a zero that is a floor is no answer.
		return unknown("nothing modelled is reachable from it, but that is a lower bound: " + b.LowerBound)
	case b.Known:
		return line(WhereNo, "no: reaches no other asset")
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

func originLine(fc FindingContext, kind string, scoped bool) WhereLine {
	f := fc.Finding
	p := fc.Provenance
	switch kind {
	case WhereKindIaC:
		return line(WhereKnown, "the repository's own code: "+f.ResourceID, resourceLinks(f)...)
	case WhereKindGitHub, WhereKindSecret, WhereKindCode:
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
		return packageOriginLine(fc, scoped)
	}
	if l := fc.OwnerLink; l != nil {
		return ownerLinkOrigin(*l)
	}
	return unknown("no repository is linked to it: no IaC state or deploy link names one")
}

// packageOriginLine names the repositories linked to an image, or that
// depend on the package, from the reads already made.
func packageOriginLine(fc FindingContext, scoped bool) WhereLine {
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

// ownerProvenanceWords says how an image-to-repository link was derived,
// from the edge's own provenance; it never claims a build it did not see.
func ownerProvenanceWords(provenance, repo string) string {
	switch provenance {
	case "build_push":
		return "a workflow in " + repo + " pushes this image"
	case "compose_build":
		return "a compose file in " + repo + " builds this image"
	case "image_ref":
		return "a file in " + repo + " names this image"
	case "iac_manifest":
		return "a Kubernetes manifest in " + repo + " declares it"
	case "iac_terraform":
		return "Terraform in " + repo + " declares it"
	case "gh_workflow":
		return "a workflow in " + repo + " references it"
	case "tag_commit":
		return "the image tag is a commit of " + repo
	case "oci_revision":
		return "the image's OCI revision annotation names a commit of " + repo
	case "identifier_harvest":
		return "a file in " + repo + " names it"
	}
	return "a link whose derivation is not recorded"
}

func fixLine(fc FindingContext) WhereLine {
	f := fc.Finding
	// The no-fixed-version placeholder is a derivation that failed, not a fix.
	underived := firstSentence(f.Remediation) == finding.NoFixedVersionRemediation
	if fix := firstSentence(f.Remediation); fix != "" && !underived {
		return line(WhereKnown, fix)
	}
	if c := fc.CVE; c != nil && c.FixedVersion != "" {
		pkg := c.FixedPackage
		if pkg == "" {
			pkg = f.ResourceName
		}
		return line(WhereKnown, "Upgrade "+pkg+" to "+c.FixedVersion+".")
	}
	if underived {
		return unknown("the fixed version could not be derived from the advisory")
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
