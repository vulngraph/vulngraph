// Package jobs — the lifecycle edge for IaC findings.
//
// An IaC finding is raised by scanning a repository's Terraform, not by a
// registry check over a collected asset, so the check-registry reconcile
// (reconcileResolvedFindings) never sees it: its resource is the github_repo,
// which usually does not change when a .tf file does. It closes the way a
// provider listing's findings do — by absence from a scan proven complete for
// that repository (collect.IaCFindingsFamily).
package jobs

import (
	"context"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// iacSource is the finding source the GitHub collector records IaC
// misconfigurations under.
const iacSource = "iac"

// completedIaCRepos returns the repositories whose IaC scan this sweep proved
// complete.
func completedIaCRepos(completed []collect.ScopeEnumeration) []string {
	var out []string
	for _, se := range completed {
		if repo, ok := strings.CutSuffix(se.Scope, "/"+collect.IaCFindingsFamily); ok && repo != "" {
			out = append(out, repo)
		}
	}
	return out
}

// reconcileIaCFindings resolves, as fixed, every stored open IaC finding on a
// repository whose scan was proven complete this sweep and which the scan did
// not emit again: every file was read and parsed, so the code no longer
// declares the misconfiguration. Only findings this connector last emitted
// are judged. A truncated tree, a capped or unread file, or a file that does
// not parse leaves the repository out of completed, and its findings stay
// open. Any read or write error resolves nothing; the next sweep retries.
func reconcileIaCFindings(ctx context.Context, svc findingLifecycler, connectorID string, completed []collect.ScopeEnumeration, emittedIDs map[string]bool) {
	repos := completedIaCRepos(completed)
	if len(repos) == 0 || connectorID == "" {
		return
	}
	logger := log.FromContext(ctx)
	var toResolve []finding.Finding
	for start := 0; start < len(repos); start += reconcileBatch {
		end := min(start+reconcileBatch, len(repos))
		stored, err := svc.ByResourceIDs(ctx, repos[start:end])
		if err != nil {
			logger.Warn().Err(err).Msg("sync: IaC reconcile read failed (nothing resolved)")
			return
		}
		for _, f := range stored {
			if f.Source == iacSource && f.ResourceType == "github_repo" && !f.Resolved() && !emittedIDs[f.ID] &&
				f.Metadata[finding.ProvenanceConnectorKey] == connectorID {
				toResolve = append(toResolve, f)
			}
		}
	}
	if len(toResolve) == 0 {
		return
	}
	if err := svc.Resolve(ctx, toResolve, finding.ReasonFixed); err != nil {
		logger.Warn().Err(err).Int("findings", len(toResolve)).Msg("sync: IaC reconcile resolve failed")
		return
	}
	logger.Info().Int("findings", len(toResolve)).Msg("sync: IaC findings resolved (no longer in the code)")
}
