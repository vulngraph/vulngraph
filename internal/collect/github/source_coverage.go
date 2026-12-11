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

// kindIaCScan is not a declared kind: it carries the coverage of the IaC
// misconfiguration scan, which reads the Terraform files kindTFResource reads
// (without depending on the Terraform state read), the manifests
// kindK8sWorkload reads and the Dockerfiles kindImageBuild reads. kindK8sPosture records the manifests that were read
// but could not be scanned (templates, undecodable objects); absent, none.
const (
	kindIaCScan    = "iac_scan"
	kindK8sPosture = "iac_k8s_posture"
)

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
	out[kindIaCScan] = worseCoverage(worseCoverage(out[kindTFResource], out[kindK8sWorkload]),
		worseCoverage(out[kindImageBuild], filesCoverage(files, kindK8sPosture)))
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

// markIaCScanComplete claims a repository's IaC findings complete where every
// Terraform file of its default branch was read and parsed: only then does the
// absence of a finding the store holds prove the code no longer raises it. A
// truncated tree, a file cap, an unread or unparsable file claims nothing.
func markIaCScanComplete(result *collect.Result, repos []repo, coverage map[string]map[string]string, findings []finding.Finding) {
	counts := map[string]int{}
	for _, f := range findings {
		if f.Source == "iac" {
			counts[f.ResourceID]++
		}
	}
	for _, r := range repos {
		if coverage[r.FullName][kindIaCScan] == coverageComplete {
			result.MarkComplete(r.FullName+"/"+collect.IaCFindingsFamily, []string{collect.IaCFindingType}, counts[r.FullName])
		}
	}
}

// markDepartedComplete claims every declared kind of a repository that left
// the installation fully enumerated, at nothing: a complete listing that no
// longer holds the repository proves none of its declarations remain.
func markDepartedComplete(result *collect.Result, departed []string) {
	for _, name := range departed {
		for _, kind := range declaredKinds {
			result.MarkComplete(name+"/"+declaredFamilies[kind], []string{kind}, 0)
		}
	}
}
