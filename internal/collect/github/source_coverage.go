package github

// The declared kinds: the asset types a repository's files produce. Each is
// read by its own reader with its own file cap, so each has its own coverage.
const (
	kindK8sWorkload   = "declared_k8s_workload"
	kindTFResource    = "declared_tf_resource"
	kindImageBuild    = "declared_image_build"
	kindCloudIdentity = "declared_cloud_identity"
)

var declaredKinds = []string{kindK8sWorkload, kindTFResource, kindImageBuild, kindCloudIdentity}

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
	out[kindTFResource] = worseCoverage(out[kindTFResource], state)
	return out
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
