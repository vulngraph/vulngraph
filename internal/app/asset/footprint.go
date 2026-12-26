package asset

import "fmt"

// Footprint is where a package or container image is, on a list row: how
// many images, hosts and repositories carry a package (or workloads run an
// image), whether it runs, and a few of those places. Counts are of fresh
// edges, so they are measurements of what the inventory holds now.
type Footprint struct {
	Images    int // container images shipping the package
	Hosts     int // virtual machines and other non-image runners
	Repos     int // repositories declaring it as a dependency
	Workloads int // for an image: the workloads running it
	// RunningImages is how many of Images a workload runs.
	RunningImages int
	// Running is yes, no or unknown; RunningWhy says why it is unknown.
	Running    RunningState
	RunningWhy string
	Top        []Location
}

// Location is one place a package or image is: an image, host, repository
// or workload. Name is empty when its row could not be read.
type Location struct {
	ID   string
	Name string
	Type string
}

// Why a running verdict is unknown. The workload inventory's own gap
// (WorkloadInventory.Gap) is the reason when it decides.
const (
	runningWhyHosts    = "installed on %d %s; whether a process loads it is not collected"
	runningWhyRepoOnly = "declared only as a repository dependency; no deployed copy was seen"
	runningWhyNowhere  = "no install location was recorded"
	// runningWhyUnconfirmed is unconfirmedRunnerGap for a package: an image
	// shipping it is linked only by a workload that did not re-read it.
	runningWhyUnconfirmed = "an image shipping it is linked only to a workload that did not resolve every running container's image digest, so whether that image still runs is unknown"
)

// PackageFootprint is a package's footprint from its runner counts by type,
// how many of its images a workload runs (and how many only unconfirmed edges
// link), and the workload inventory's gap ("" when complete). It is the
// verdict runningCond selects by: running through a running image; not
// running only when every location is an image, no workload is linked to any
// of them and the inventory would have seen one; otherwise unknown, saying
// why.
func PackageFootprint(counts []RunnerCount, runs ImageRuns, inventoryGap string) Footprint {
	var fp Footprint
	var images, hosts, repos []string
	for _, rc := range counts {
		switch rc.Type {
		case "container_image":
			fp.Images += rc.Count
			images = append(images, rc.Sample...)
		case "github_repo":
			fp.Repos += rc.Count
			repos = append(repos, rc.Sample...)
		default:
			fp.Hosts += rc.Count
			hosts = append(hosts, rc.Sample...)
		}
	}
	fp.RunningImages = runs.Running
	switch {
	case runs.Running > 0:
		fp.Running = RunningYes
	case fp.Hosts > 0:
		fp.Running, fp.RunningWhy = RunningUnknown, fmt.Sprintf(runningWhyHosts, fp.Hosts, pluralVerb(fp.Hosts, "host", "hosts"))
	case runs.Unconfirmed > 0:
		fp.Running, fp.RunningWhy = RunningUnknown, runningWhyUnconfirmed
	case fp.Images > 0 && inventoryGap == "":
		fp.Running = RunningNo
	case fp.Images > 0:
		fp.Running, fp.RunningWhy = RunningUnknown, inventoryGap
	case fp.Repos > 0:
		fp.Running, fp.RunningWhy = RunningUnknown, runningWhyRepoOnly
	default:
		fp.Running, fp.RunningWhy = RunningUnknown, runningWhyNowhere
	}
	for _, group := range []struct {
		ids []string
		typ string
	}{{images, "container_image"}, {hosts, "host"}, {repos, "github_repo"}} {
		for _, id := range group.ids {
			if len(fp.Top) < footprintSample {
				fp.Top = append(fp.Top, Location{ID: id, Type: group.typ})
			}
		}
	}
	return fp
}

// ImageFootprint is an image's footprint: the workloads running it. An image
// only unconfirmed edges link (unconfirmedRunner) is unknown, as its
// locations read says, and running on nothing is a measurement only with a
// complete workload inventory.
func ImageFootprint(w RunnerCount, inventoryGap string) Footprint {
	fp := Footprint{Workloads: w.Count}
	switch {
	case w.Count > 0:
		fp.Running = RunningYes
	case w.Unconfirmed > 0:
		fp.Running, fp.RunningWhy = RunningUnknown, unconfirmedRunnerGap
	case inventoryGap == "":
		fp.Running = RunningNo
	default:
		fp.Running, fp.RunningWhy = RunningUnknown, inventoryGap
	}
	for _, id := range w.Sample {
		fp.Top = append(fp.Top, Location{ID: id, Type: "workload"})
	}
	return fp
}
