package github

import (
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// metaWorkflowCoverageReason says on a github_repo why its workflow_coverage
// is not complete: which file could not be read or parsed, an archived
// repository, an empty one, or a workflow directory that could not be listed.
const metaWorkflowCoverageReason = "workflow_coverage_reason"

// maxWorkflowReasons bounds how many causes the reason names.
const maxWorkflowReasons = 3

// workflowCoverageReason joins a snapshot's causes, the first few named.
func workflowCoverageReason(reasons []string) string {
	if len(reasons) == 0 {
		return ""
	}
	named := reasons[:min(len(reasons), maxWorkflowReasons)]
	out := strings.Join(named, "; ")
	if more := len(reasons) - len(named); more > 0 {
		out += fmt.Sprintf("; and %d more", more)
	}
	return out
}

// workflowsRetirable reports whether an incomplete snapshot still says which
// of the repository's stored workflows are gone. It does when the workflow
// directory was listed in full and the stored snapshot (stored, the
// repository's last workflow_snapshot) was there to carry over every listed
// file that could not be read or parsed now: then each stored workflow is
// either re-emitted under its own id, or its file is gone, or a newer version
// of the file replaced it. An archived or empty repository is never listed,
// so it retires nothing; nor does one whose stored snapshot did not decode
// (storedErr), which carried nothing.
func workflowsRetirable(s workflowSnapshot, stored string, storedErr error) bool {
	return s.listed && stored != "" && storedErr == nil
}

// repositoryScoped stamps the repository as a row's region: the rows retired
// per repository are matched to their "<repository>/github:repo-workflows"
// scope by region, as the declared rows are.
func repositoryScoped(a asset.Asset, r repo) asset.Asset {
	a.Region = r.FullName
	return a
}
