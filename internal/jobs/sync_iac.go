// Package jobs — the lifecycle edge for IaC findings.
//
// An IaC finding is raised by scanning a repository's Terraform, not by a
// registry check over a collected asset, so the check-registry reconcile
// (reconcileResolvedFindings) never sees it: its resource is the github_repo,
// which usually does not change when a .tf file does. It closes the way a
// provider listing's findings do — by absence from a scan proven complete for
// that repository and source (collect.IaCFindingsFamily).
package jobs

import (
	"context"
	"path"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	iacscan "github.com/vulngraph/vulngraph/internal/scanner/iac"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// iacSource is the finding source the GitHub collector records IaC
// misconfigurations under.
const iacSource = "iac"

// completedIaCScans returns, per repository, the IaC sources whose scan this
// sweep proved complete.
func completedIaCScans(completed []collect.ScopeEnumeration) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	marker := "/" + collect.IaCFindingsFamily + "/"
	for _, se := range completed {
		i := strings.LastIndex(se.Scope, marker)
		if i <= 0 {
			continue
		}
		repo, source := se.Scope[:i], se.Scope[i+len(marker):]
		if out[repo] == nil {
			out[repo] = map[string]bool{}
		}
		out[repo][source] = true
	}
	return out
}

// iacSourceOf is a stored finding's IaC source. One recorded before sources
// were is a Terraform finding.
func iacSourceOf(f finding.Finding) string {
	if s := f.Metadata[collect.IaCSourceKey]; s != "" {
		return s
	}
	return "terraform"
}

// legacyModuleID reports a Terraform finding recorded under the ID format
// that named a resource in a module directory by its address alone. Its rule
// still runs, but under the module-qualified ID, so this one fell silent
// because its key changed, not because the code did.
func legacyModuleID(f finding.Finding) bool {
	res, file := f.Metadata["iac_resource"], f.Metadata["iac_file"]
	return iacSourceOf(f) == "terraform" && res != "" && !strings.Contains(res, "/") &&
		!strings.HasPrefix(res, "module.") && path.Dir(file) != "."
}

// reconcileIaCFindings resolves, as fixed, every stored open IaC finding
// whose source's scan was proven complete for its repository this sweep and
// which the scan did not emit again: every file of that source was read and
// judged, so the code no longer declares the misconfiguration. undecided are
// the findings whose check could not evaluate the declaration this sweep;
// they are neither raised nor cleared, so they stay open. A finding from a
// rule the scanner no longer has, or recorded under a retired ID format, is
// closed as provider_closed instead: it was retired, not fixed. Only findings
// this connector last emitted are judged. Any read error resolves nothing;
// the next sweep retries.
func reconcileIaCFindings(ctx context.Context, svc findingLifecycler, connectorID string, completed []collect.ScopeEnumeration, emittedIDs map[string]bool, undecided []string) {
	scans := completedIaCScans(completed)
	if len(scans) == 0 || connectorID == "" {
		return
	}
	held := make(map[string]bool, len(undecided))
	for _, id := range undecided {
		held[id] = true
	}
	repos := make([]string, 0, len(scans))
	for repo := range scans {
		repos = append(repos, repo)
	}
	sort.Strings(repos)
	logger := log.FromContext(ctx)
	var fixed, retired []finding.Finding
	for start := 0; start < len(repos); start += reconcileBatch {
		end := min(start+reconcileBatch, len(repos))
		stored, err := svc.ByResourceIDs(ctx, repos[start:end])
		if err != nil {
			logger.Warn().Err(err).Msg("sync: IaC reconcile read failed (nothing resolved)")
			return
		}
		for _, f := range stored {
			if f.Source != iacSource || f.ResourceType != "github_repo" || f.Resolved() || emittedIDs[f.ID] || held[f.ID] ||
				f.Metadata[finding.ProvenanceConnectorKey] != connectorID || !scans[f.ResourceID][iacSourceOf(f)] {
				continue
			}
			if iacscan.Produces(f.CheckID) && !legacyModuleID(f) {
				fixed = append(fixed, f)
			} else {
				retired = append(retired, f)
			}
		}
	}
	resolveIaC(ctx, svc, fixed, finding.ReasonFixed)
	// A rule the scanner no longer has fell silent because it was retired, not
	// because the code changed: the producer closed it.
	resolveIaC(ctx, svc, retired, finding.ReasonProviderClosed)
}

func resolveIaC(ctx context.Context, svc findingLifecycler, fs []finding.Finding, reason finding.ResolutionReason) {
	if len(fs) == 0 {
		return
	}
	logger := log.FromContext(ctx)
	if err := svc.Resolve(ctx, fs, reason); err != nil {
		logger.Warn().Err(err).Int("findings", len(fs)).Msg("sync: IaC reconcile resolve failed")
		return
	}
	logger.Info().Int("findings", len(fs)).Str("reason", string(reason)).Msg("sync: IaC findings resolved (no longer raised by the scan)")
}
