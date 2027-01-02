package github

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/collect/iac"
)

// workflowClosures closes superseded IDs and paths that a successful new
// observation rules out. A failed read or unknown identity is not remediation
// evidence.
func workflowClosures(baseURL string, repos []repo, prior map[string]map[string]string, current workflowInventory, apps appInventory) []collect.FindingClosure {
	idx := newAppScopeIndex(apps.Snapshot, repos)
	var priorApps appSnapshot
	_ = json.Unmarshal([]byte(prior[apps.ID]["snapshot"]), &priorApps)
	oldIdx := newAppScopeIndex(priorApps, repos)
	active := map[string]bool{}
	for _, f := range current.Findings {
		active[f.ID] = true
	}
	var closures []collect.FindingClosure
	legacyClosed := map[string]bool{}
	for _, r := range repos {
		var old, now workflowSnapshot
		if json.Unmarshal([]byte(prior[r.FullName]["workflow_snapshot"]), &old) != nil {
			continue
		}
		if json.Unmarshal([]byte(current.Metadata[r.FullName]["workflow_snapshot"]), &now) != nil || now.Coverage != "complete" {
			continue
		}
		currentPaths := map[string]iac.WorkflowSupplyChain{}
		for _, w := range now.Workflows {
			currentPaths[w.Path] = w
		}
		for _, w := range old.Workflows {
			oldID := workflowID(baseURL, r.FullName, w)
			replacement, exists := currentPaths[w.Path]
			for _, token := range w.Tokens {
				id := "github-app-public-input-private-access:" + tokenScopeID(oldID, token, oldIdx)
				if active[id] {
					continue
				}
				safe := !exists
				if exists {
					matched := false
					for _, next := range replacement.Tokens {
						if next.Job == token.Job && next.Step == token.Step {
							matched = true
							safe = safe || tokenPathRuledOut(baseURL, r, next, idx, apps.Snapshot.Coverage)
						}
					}
					safe = safe || !matched
				}
				if safe {
					closures = append(closures, pathClosure(id))
				}
			}
			for _, token := range w.Tokens {
				id := "github-app-key-untrusted-job:" + tokenScopeID(oldID, token, oldIdx)
				if active[id] {
					continue
				}
				safe := !exists
				if exists {
					risky := false
					for _, next := range replacement.Tokens {
						if next.Job == token.Job && next.Step == token.Step && next.CredentialProvided && next.PublicInput && next.UntrustedExecution && next.Condition != "disabled" {
							risky = true
						}
					}
					safe = safe || !risky
				}
				if safe && token.CredentialProvided {
					closures = append(closures, pathClosure(id))
				}
			}
			for _, cloud := range w.Cloud {
				prefix := "github-workflow-public-input-cloud-" + cloud.Provider + ":" + oldID
				jobID := prefix + ":job:" + cloud.Job
				stepID := jobID + ":" + strconv.Itoa(cloud.Step)
				providerPotential, jobPotential, providerActive, jobActive := false, false, false, false
				if exists {
					for _, next := range replacement.Cloud {
						if next.Provider != cloud.Provider || !cloudPathPotential(next) {
							continue
						}
						providerPotential = true
						newID := "github-workflow-public-input-cloud-" + next.Provider + ":" + workflowID(baseURL, r.FullName, replacement) + ":job:" + next.Job + ":" + strconv.Itoa(next.Step)
						providerActive = providerActive || active[newID]
						if next.Job == cloud.Job {
							jobPotential = true
							jobActive = jobActive || active[newID]
						}
					}
				}
				for _, candidate := range []struct {
					id      string
					retire  bool
					migrate bool
				}{
					{prefix, providerActive || !providerPotential, providerActive},
					{jobID, jobActive || !jobPotential, jobActive},
				} {
					if candidate.retire && !active[candidate.id] && !legacyClosed[candidate.id] {
						legacyClosed[candidate.id] = true
						closure := pathClosure(candidate.id)
						if candidate.migrate {
							closure.Note = "Superseded by step-specific workflow findings in a complete GitHub observation."
						}
						closures = append(closures, closure)
					}
				}
				if !active[stepID] && !legacyClosed[stepID] {
					stepPotential := false
					if exists {
						for _, next := range replacement.Cloud {
							if next.Provider == cloud.Provider && next.Job == cloud.Job && next.Step == cloud.Step && cloudPathPotential(next) {
								stepPotential = true
							}
						}
					}
					if !stepPotential || (jobActive && workflowID(baseURL, r.FullName, replacement) != oldID) {
						legacyClosed[stepID] = true
						closure := pathClosure(stepID)
						if stepPotential {
							closure.Note = "Superseded by a step-specific workflow finding in a complete GitHub observation."
						}
						closures = append(closures, closure)
					}
				}
			}
		}
	}
	return closures
}

func tokenPathRuledOut(baseURL string, r repo, t iac.WorkflowToken, idx appScopeIndex, coverage string) bool {
	if (!t.CredentialProvided && !t.Federated) || !t.PublicInput || !t.UntrustedExecution || t.Condition == "disabled" {
		return true
	}
	_, count, resolution, permissions := resolveTokenScope(baseURL, r, t, "", idx, "complete")
	if resolution == "suspended" || resolution == "exceeds_grant" {
		return true
	}
	if resolution == "resolved" {
		return count == 0 || !repositoryContentAccess(permissions)
	}
	if resolution == "installation" {
		if !repositoryContentAccess(permissions) {
			return true
		}
		app := t.AppID
		if t.ClientID != "" {
			app = t.ClientID
		}
		matches := idx.Installations[app+"@"+strings.ToLower(t.Owner)]
		return count == 0 && len(matches) == 1 && matches[0].Membership == "complete"
	}
	// A complete authoritative installation inventory can prove an installation
	// removed, but an unresolved expression cannot identify which one was used.
	if coverage == "complete" && t.AppID != "" && t.Owner != "" && t.Scope != "unknown" {
		return len(idx.Installations[t.AppID+"@"+strings.ToLower(t.Owner)]) == 0
	}
	return false
}
func pathClosure(id string) collect.FindingClosure {
	return collect.FindingClosure{ID: id, Source: "supply_chain", Reason: finding.ReasonFixed, Note: "Complete GitHub observation rules out the previously reported potential path; no execution was asserted."}
}
