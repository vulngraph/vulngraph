package github

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// The declared kinds: the asset types a repository's files produce. Each is
// read by its own reader with its own file cap, so each has its own coverage.
const (
	kindK8sWorkload   = "declared_k8s_workload"
	kindTFResource    = "declared_tf_resource"
	kindImageBuild    = "declared_image_build"
	kindCloudIdentity = "declared_cloud_identity"
)

// The IaC coverage kinds are not declared kinds: each carries the coverage of
// one IaC source's scan (iacCoverageKinds). Terraform reads the files
// kindTFResource reads (without depending on the state read) and is degraded
// further by kindIaCTFEval, an evaluation that stopped early; manifests are
// the reads kindK8sWorkload covers, degraded by kindK8sPosture for a manifest
// read but not judged (a template, an undecodable object); Dockerfiles are the
// reads kindImageBuild covers. kindIaCTFEval and kindK8sPosture are recorded
// only when degraded.
const (
	kindIaCTFEval  = "iac_tf_eval"
	kindK8sPosture = "iac_k8s_posture"
)

// iacCoverageKinds maps each IaC source to its coverage kind.
var iacCoverageKinds = map[string]string{
	"terraform":  "iac_terraform",
	"kubernetes": "iac_kubernetes",
	"dockerfile": "iac_dockerfile",
}

var declaredKinds = []string{kindK8sWorkload, kindTFResource, kindImageBuild, kindCloudIdentity}

// declaredFamilies is each declared kind's retirement scope family. The scope
// key is "<repository full name>/<family>" and must match forget's audited
// list, where the prefix selects rows by the Region the projectors stamp.
var declaredFamilies = map[string]string{
	kindK8sWorkload:   "github:declared-k8s",
	kindTFResource:    "github:declared-tf",
	kindImageBuild:    "github:declared-images",
	kindCloudIdentity: "github:declared-identities",
}

// Coverage values, the vocabulary sbom_coverage and workflow_coverage use.
// Only coverageComplete says the rows emitted for a kind are all the
// repository declares; every other value means some may be missing, so their
// absence is not evidence that a declaration was removed.
const (
	coverageComplete = "complete"
	// coveragePartial: the tree was listed, and a file cap, a truncated tree,
	// an oversized file or a failed read left some of it unread.
	coveragePartial = "partial"
	// coverageUnknown: nothing could be read for the kind.
	coverageUnknown  = "unknown"
	coverageArchived = "not_collected_archived"
)

// sourceCoverageKey is the github_repo metadata key carrying the least
// complete of the declared kinds' coverage.
const sourceCoverageKey = "source_coverage"

func coverageRank(v string) int {
	switch v {
	case coverageComplete:
		return 0
	case coveragePartial:
		return 1
	default:
		return 2
	}
}

// worseCoverage returns the less complete of two coverage values.
func worseCoverage(a, b string) string {
	if coverageRank(b) > coverageRank(a) {
		return b
	}
	return a
}

func uniformCoverage(v string) map[string]string {
	out := make(map[string]string, len(declaredKinds))
	for _, kind := range declaredKinds {
		out[kind] = v
	}
	return out
}

// declaredCoverage is one repository's coverage per declared kind. files is
// what the repository's file reads proved and state what its Terraform state
// reads proved: declared_tf_resource rows need both.
func declaredCoverage(r repo, files map[string]string, state string) map[string]string {
	if r.Archived {
		return uniformCoverage(coverageArchived)
	}
	if r.DefaultBranch == "" {
		return uniformCoverage(coverageUnknown)
	}
	out := uniformCoverage(coverageUnknown)
	for _, kind := range declaredKinds {
		if v, ok := files[kind]; ok {
			out[kind] = v
		}
	}
	out[iacCoverageKinds["terraform"]] = worseCoverage(out[kindTFResource], filesCoverage(files, kindIaCTFEval))
	out[iacCoverageKinds["kubernetes"]] = worseCoverage(out[kindK8sWorkload], filesCoverage(files, kindK8sPosture))
	out[iacCoverageKinds["dockerfile"]] = out[kindImageBuild]
	out[kindTFResource] = worseCoverage(out[kindTFResource], state)
	return out
}

// filesCoverage is an internal kind's coverage, which a read records only when
// it degrades it.
func filesCoverage(files map[string]string, kind string) string {
	if v, ok := files[kind]; ok {
		return v
	}
	return coverageComplete
}

// sourceCoverageMetadata is the coverage metadata of one github_repo asset: a
// "<kind>_coverage" key per declared kind and source_coverage for the least
// complete of them. A repository whose sources were never reached is unknown.
func sourceCoverageMetadata(coverage map[string]string) map[string]string {
	if coverage == nil {
		coverage = uniformCoverage(coverageUnknown)
	}
	out := make(map[string]string, len(declaredKinds)+1)
	worst := coverageComplete
	for _, kind := range declaredKinds {
		v := coverage[kind]
		if v == "" {
			v = coverageUnknown
		}
		out[kind+"_coverage"] = v
		worst = worseCoverage(worst, v)
	}
	out[sourceCoverageKey] = worst
	return out
}

// markDeclaredComplete claims a repository's declared rows of one kind fully
// enumerated only where that kind's coverage is complete: this claim is what
// lets the sync worker retire a stored row the repository no longer derives,
// so an unread, truncated or capped repository must claim nothing. The caller
// has already established that the repository listing itself was complete.
func markDeclaredComplete(result *collect.Result, repos []repo, coverage map[string]map[string]string, assets []asset.Asset) {
	type scope struct{ repo, kind string }
	counts := map[scope]int{}
	for _, a := range assets {
		if _, ok := declaredFamilies[a.Type]; ok {
			counts[scope{a.Region, a.Type}]++
		}
	}
	for _, r := range repos {
		for _, kind := range declaredKinds {
			if coverage[r.FullName][kind] == coverageComplete {
				result.MarkComplete(r.FullName+"/"+declaredFamilies[kind], []string{kind}, counts[scope{r.FullName, kind}])
			}
		}
	}
}

// markIaCScanComplete claims a repository's IaC findings complete per source
// where every file of that source was read and judged: only then does the
// absence of a finding the store holds prove the code no longer raises it. A
// truncated tree, a file cap, an unread or unparsable file, a scan that ran
// out of budget or a templated manifest claims nothing for its source, and
// nothing more.
func markIaCScanComplete(result *collect.Result, repos []repo, coverage map[string]map[string]string, findings []finding.Finding) {
	counts := map[string]int{}
	for _, f := range findings {
		if f.Source == "iac" {
			counts[f.ResourceID+"\x00"+f.Metadata[collect.IaCSourceKey]]++
		}
	}
	for _, r := range repos {
		for _, source := range collect.IaCSources {
			if coverage[r.FullName][iacCoverageKinds[source]] == coverageComplete {
				result.MarkComplete(r.FullName+"/"+collect.IaCFindingsFamily+"/"+source, []string{collect.IaCFindingType},
					counts[r.FullName+"\x00"+source])
			}
		}
	}
}

// markDepartedComplete claims every declared kind, and the workflows, of a
// repository that left the installation fully enumerated, at nothing: a
// complete listing that no longer holds the repository proves none of its
// declarations or workflows remain.
func markDepartedComplete(result *collect.Result, departed []string) {
	for _, name := range departed {
		for _, kind := range declaredKinds {
			result.MarkComplete(name+"/"+declaredFamilies[kind], []string{kind}, 0)
		}
		markWorkflowTypes(result, name+"/"+repoWorkflowsFamily, nil)
	}
}

// repoWorkflowsFamily is the per-repository workflow retirement scope: the
// prefix is the repository's full name, which its workflow rows carry as
// region (repositoryScoped).
const repoWorkflowsFamily = "github:repo-workflows"

var repoWorkflowTypes = []string{"github_workflow", "github_workflow_reference", "declared_ci_access"}

// markWorkflowsComplete claims each repository's workflows on its own when its
// workflow directory was read so that every stored workflow it no longer
// holds is gone (workflowInventory.Retirable). The per-repository claim is
// what retires an edited or deleted workflow, and closes its findings, on a
// sweep that read the repository in full while others were left unread; a
// repository that was not read claims nothing. The installation's claim, when
// every repository's were enumerated, is join's (installationClaims).
func markWorkflowsComplete(result *collect.Result, repos []repo, workflows workflowInventory) {
	counts := map[string]map[string]int{}
	for _, a := range workflows.Assets {
		if counts[a.Region] == nil {
			counts[a.Region] = map[string]int{}
		}
		counts[a.Region][a.Type]++
	}
	for _, r := range repos {
		if workflows.Retirable[r.FullName] {
			markWorkflowTypes(result, r.FullName+"/"+repoWorkflowsFamily, counts[r.FullName])
		}
	}
}

// markWorkflowTypes claims scope once per workflow type, each with its own
// row count: the sync checks a claim's delivery type by type, so one count
// summed over the three types would read as an undelivered claim whenever a
// repository holds more than one of them.
func markWorkflowTypes(result *collect.Result, scope string, counts map[string]int) {
	for _, t := range repoWorkflowTypes {
		result.MarkComplete(scope, []string{t}, counts[t])
	}
}
