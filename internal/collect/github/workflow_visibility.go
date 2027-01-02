package github

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect/iac"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type workflowSnapshot struct {
	Workflows []iac.WorkflowSupplyChain `json:"workflows"`
	Coverage  string                    `json:"coverage"`
	// parsed holds the paths read and parsed in full by this read. The other
	// workflows of an incomplete snapshot are carried over from an earlier one.
	parsed map[string]bool
	// listed: the default branch's workflow directory was listed in full, so a
	// path missing from it is gone from the repository.
	listed bool
	// retirable: every stored workflow of the repository this snapshot does
	// not hold is gone (workflowsRetirable).
	retirable bool
	// reasons say why Coverage is not complete, for workflow_coverage_reason.
	reasons []string
}
type workflowInventory struct {
	Assets   []asset.Asset
	Edges    []asset.Edge
	Findings []finding.Finding
	Metadata map[string]map[string]string
	Complete bool
	// Snapshots holds each repository's parsed workflows as read, before the
	// JSON encoding in Metadata drops the difference between empty and absent.
	Snapshots map[string]workflowSnapshot
	// Retirable names the repositories whose stored workflows this sweep may
	// retire for their absence (markWorkflowsComplete).
	Retirable map[string]bool
}

func (c *Collector) collectWorkflowVisibility(ctx context.Context, baseURL, token string, repos []repo, prior map[string]map[string]string, apps appInventory) workflowInventory {
	return c.collectWorkflowVisibilityIndexed(ctx, baseURL, token, repos, prior, newAppScopeIndex(apps.Snapshot, repos))
}

func (c *Collector) collectWorkflowVisibilityIndexed(ctx context.Context, baseURL, token string, repos []repo, prior map[string]map[string]string, index appScopeIndex) workflowInventory {
	out := workflowInventory{Metadata: map[string]map[string]string{}, Complete: true, Snapshots: map[string]workflowSnapshot{}, Retirable: map[string]bool{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, workflowConcurrency)
	for _, r := range repos {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			out.Complete = false
			return out
		}
		wg.Add(1)
		go func(r repo) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					mu.Lock()
					out.Complete = false
					mu.Unlock()
					log.FromContext(ctx).Error().Interface("panic", rec).Msg("workflow visibility scan failed")
				}
			}()
			snapshot := workflowSnapshot{Coverage: "complete"}
			listed := map[string]bool{}
			unknown := func(reason string) {
				snapshot.Coverage = "unknown"
				snapshot.reasons = append(snapshot.reasons, reason)
			}
			if r.Archived {
				unknown("archived: workflow files are not read for an archived repository")
			} else if r.DefaultBranch == "" {
				unknown("the repository has no default branch")
			} else {
				paths, ok := c.workflowTree(ctx, baseURL, token, r)
				if ok {
					snapshot.listed = true
				} else {
					unknown("the default branch's workflow directory could not be listed in full")
				}
				for _, path := range paths {
					listed[path] = true
					content, ok := c.workflowFile(ctx, baseURL, token, r, path)
					if !ok {
						unknown(path + ": the file could not be read")
						continue
					}
					parsed, err := iac.ParseWorkflowSupplyChain(path, []byte(content), r.FullName)
					if err != nil {
						unknown(path + ": " + err.Error())
						continue
					}
					snapshot.Workflows = append(snapshot.Workflows, parsed)
					if snapshot.parsed == nil {
						snapshot.parsed = map[string]bool{}
					}
					snapshot.parsed[path] = true
				}
			}
			snapshot.retirable = snapshot.Coverage == "complete"
			if snapshot.Coverage != "complete" {
				// Merge successfully read files with old declarations; missing files in an
				// incomplete scan are not evidence that credentials or workflows vanished.
				// A path the full listing no longer holds is: its file is gone.
				stored := prior[r.FullName]["workflow_snapshot"]
				var old workflowSnapshot
				storedErr := json.Unmarshal([]byte(stored), &old)
				read := map[string]bool{}
				for _, w := range snapshot.Workflows {
					read[w.Path] = true
				}
				for _, w := range old.Workflows {
					if !read[w.Path] && (!snapshot.listed || listed[w.Path]) {
						snapshot.Workflows = append(snapshot.Workflows, w)
					}
				}
				snapshot.retirable = workflowsRetirable(snapshot, stored, storedErr)
			}
			one := repoWorkflowInventory(baseURL, r, snapshot, index)
			mu.Lock()
			defer mu.Unlock()
			out.Assets = append(out.Assets, one.Assets...)
			out.Edges = append(out.Edges, one.Edges...)
			out.Findings = append(out.Findings, one.Findings...)
			out.Metadata[r.FullName] = one.Metadata[r.FullName]
			out.Snapshots[r.FullName] = snapshot
			out.Retirable[r.FullName] = one.Retirable[r.FullName]
			if !one.Complete {
				out.Complete = false
			}
		}(r)
	}
	wg.Wait()
	return out
}

// repoWorkflowInventory projects one repository's workflow snapshot against
// the current App installation index. The index changes without the
// repository changing, so the projection runs every sync even when the
// snapshot comes from the stored derivation of an unchanged tree.
func repoWorkflowInventory(baseURL string, r repo, snapshot workflowSnapshot, index appScopeIndex) workflowInventory {
	sort.Slice(snapshot.Workflows, func(i, j int) bool { return snapshot.Workflows[i].Path < snapshot.Workflows[j].Path })
	assets, edges, findings := projectWorkflowVisibility(baseURL, r, snapshot, index)
	meta := map[string]string{"workflow_coverage": snapshot.Coverage, "workflow_snapshot": jsonString(snapshot)}
	if reason := workflowCoverageReason(snapshot.reasons); reason != "" && snapshot.Coverage != "complete" {
		meta[metaWorkflowCoverageReason] = reason
	}
	return workflowInventory{
		Assets:    assets,
		Edges:     edges,
		Findings:  findings,
		Metadata:  map[string]map[string]string{r.FullName: meta},
		Complete:  snapshot.Coverage == "complete",
		Retirable: map[string]bool{r.FullName: snapshot.Coverage == "complete" || snapshot.retirable},
	}
}

type appScopeIndex struct {
	GrantKeys     map[int64]string
	Installations map[string][]appInstallation
	Repositories  map[string]repo
	PrivateCounts map[int64]int
	Members       map[int64]map[string]bool
}

func newAppScopeIndex(snapshot appSnapshot, repos []repo) appScopeIndex {
	idx := appScopeIndex{GrantKeys: map[int64]string{}, Installations: map[string][]appInstallation{}, Repositories: map[string]repo{}, PrivateCounts: map[int64]int{}, Members: map[int64]map[string]bool{}}
	clients := map[int64]string{}
	for _, a := range snapshot.Apps {
		clients[a.ID] = a.ClientID
	}
	for _, r := range repos {
		idx.Repositories[strings.ToLower(r.FullName)] = r
	}
	for _, i := range snapshot.Installations {
		idx.GrantKeys[i.ID] = installationGrantKey(i)
		key := strconv.FormatInt(i.AppID, 10) + "@" + strings.ToLower(i.Account.Login)
		idx.Installations[key] = append(idx.Installations[key], i)
		if client := clients[i.AppID]; client != "" {
			key = client + "@" + strings.ToLower(i.Account.Login)
			idx.Installations[key] = append(idx.Installations[key], i)
		}
		idx.Members[i.ID] = map[string]bool{}
		for _, member := range i.Members {
			member = strings.ToLower(member)
			idx.Members[i.ID][member] = true
			if idx.Repositories[member].Visibility == "private" {
				idx.PrivateCounts[i.ID]++
			}
		}
	}
	return idx
}

// workflowID keys the workflow asset by a digest of its declarations. Lint and
// the federated flag are not declarations, so a workflow that did not change
// keeps its ID, and with it every token and reference asset keyed off it.
func workflowID(baseURL, repoName string, w iac.WorkflowSupplyChain) string {
	return visibilityID(baseURL, "workflow", repoName+":"+w.Path+":"+digest(jsonString(w.Declarations())))
}

func projectWorkflowVisibility(baseURL string, r repo, snapshot workflowSnapshot, idx appScopeIndex) ([]asset.Asset, []asset.Edge, []finding.Finding) {
	var assets []asset.Asset
	var edges []asset.Edge
	var findings []finding.Finding
	now := time.Now()
	for _, w := range snapshot.Workflows {
		// A file parsed in full is evidence about itself even when another file of
		// the repository was not read; a workflow carried over from an earlier
		// snapshot is not evidence of what the file declares now.
		fileRead := snapshot.Coverage == "complete" || snapshot.parsed[w.Path]
		// Versions isolate changed declarations from old edges during retirement.
		wid := workflowID(baseURL, r.FullName, w)
		meta := map[string]string{"repo": r.FullName, "workflow_path": w.Path, "source_is_fork": strconv.FormatBool(r.Fork), "coverage": snapshot.Coverage, "triggers": jsonString(w.Triggers), "credential_references": jsonString(w.CredentialRefs), "reusable_workflows": jsonString(w.Calls), "cloud_declarations": jsonString(w.Cloud), "evidence": "declaration", "execution": "unverified"}
		if knownRepoVisibility(r.Visibility) {
			meta["source_visibility"] = r.Visibility
		}
		if len(w.PublicInputTriggers) > 0 {
			meta["public_input_triggers"] = jsonString(w.PublicInputTriggers)
		}
		addWorkflowLint(meta, w, r, fileRead)
		for _, d := range w.Cloud {
			if d.Provider == "azure" {
				meta["azure_identity_coverage"] = "unknown_client_id_to_principal_mapping"
			}
		}
		assets = append(assets, repositoryScoped(visibilityAsset(wid, "github_workflow", r.FullName+"/"+w.Path, meta, now), r))
		edges = append(edges, visibilityEdge(r.FullName, "github_repo", wid, "github_workflow", "github_workflow", "declaration", snapshot.Coverage))
		for _, call := range w.Calls {
			refID := wid + ":call:" + call.Job
			assets = append(assets, repositoryScoped(visibilityAsset(refID, "github_workflow_reference", call.Target, map[string]string{"repo": r.FullName, "target": call.Target, "secrets": call.Secrets, "condition": call.Condition, "coverage": snapshot.Coverage, "resolution": "declaration_only"}, now), r))
			edges = append(edges, visibilityEdge(wid, "github_workflow", refID, "github_workflow_reference", "github_workflow_call", "declaration", snapshot.Coverage))
		}
		for _, t := range w.Tokens {
			id := tokenScopeID(wid, t, idx)
			tm := map[string]string{"repo": r.FullName, "workflow_path": w.Path, "job": t.Job, "app_id": t.AppID, "client_id": t.ClientID, "owner": t.Owner, "scope": t.Scope, "repositories": jsonString(t.Repositories), "requested_permissions": jsonString(t.Permissions), "permission_scope": t.PermissionScope, "credential_references": jsonString(t.CredentialRefs), "condition": t.Condition, "coverage": snapshot.Coverage, "resolution": "unknown", "evidence": "declaration", "execution": "unverified"}
			tokenEdges, privateCount, resolution, effective := resolveTokenScope(baseURL, r, t, id, idx, snapshot.Coverage)
			tm["resolution"] = resolution
			if t.CredentialProvided || t.Federated {
				tm["effective_permissions"] = jsonString(effective)
			}
			assets = append(assets, visibilityAsset(id, "github_app_token_scope", t.Job+" App token", tm, now))
			declarationEdge := visibilityEdge(wid, "github_workflow", id, "github_app_token_scope", "github_workflow_token", "declaration", snapshot.Coverage)
			declarationEdge.Properties["condition"] = t.Condition
			declarationEdge.Properties["scope"] = t.Scope
			edges = append(edges, declarationEdge)
			for i := range tokenEdges {
				tokenEdges[i].Properties["condition"] = t.Condition
				tokenEdges[i].Properties["scope"] = t.Scope
			}
			edges = append(edges, tokenEdges...)
			if fileRead && snapshot.Coverage != "complete" {
				// The token edges above keep the repository's unknown coverage; the
				// path itself depends only on this file and the installation.
				_, privateCount, _, effective = resolveTokenScope(baseURL, r, t, id, idx, "complete")
			}
			exposed := knownRepoVisibility(r.Visibility) && fileRead && t.PublicInput && t.UntrustedExecution && t.Condition != "disabled"
			if exposed && t.CredentialProvided {
				f := workflowPathFinding(id, "github_app_token_scope", r, w.Path, "github-app-key-untrusted-job", "Untrusted job may expose an App private key despite token narrowing", t.Condition, now)
				f.Metadata["requested_scope"] = t.Scope
				f.Metadata["app_identity"] = t.AppID
				f.Metadata["key_identity"] = "unverified"
				f.Metadata["credential"] = "github_app_private_key"
				f.Metadata["credential_step"] = strconv.Itoa(t.Step)
				f.Metadata["credential_references"] = jsonString(t.CredentialRefs)
				pathEvidence(&f, w, t.Job, t.Untrusted, snapshot.Coverage)
				f.Description = "The same job declares an App private-key input and potential untrusted execution. A narrowed installation token does not narrow the private key used to mint it. Key validity, process isolation, runtime conditions and successful credential exposure are unverified. Secret-reference names are not shared-credential identities."
				findings = append(findings, f)
			}
			if exposed && (t.CredentialProvided || t.Federated) && privateCount > 0 && repositoryContentAccess(effective) {
				f := workflowPathFinding(id, "github_app_token_scope", r, w.Path, "github-app-public-input-private-access", fmt.Sprintf("Untrusted-input workflow may expose App access to %d other observed private repositories", privateCount), t.Condition, now)
				f.Metadata["credential"] = "github_app_installation_token"
				if t.Federated {
					f.Metadata["credential"] = "github_app_oidc_exchange"
					f.Metadata["federated"] = "true"
					f.Description += " The token step has no private key: it exchanges the run's GitHub OIDC token for the installation token, so code that runs in this workflow, or a change to it, acts as the App."
				}
				f.Metadata["credential_step"] = strconv.Itoa(t.Step)
				pathEvidence(&f, w, t.Job, t.Untrusted, snapshot.Coverage)
				findings = append(findings, f)
			}
		}
		for _, d := range w.Cloud {
			if knownRepoVisibility(r.Visibility) && fileRead && cloudPathPotential(d) && (d.Resolved || d.CredentialProvided) {
				f := workflowPathFinding(wid, "github_workflow", r, w.Path, "github-workflow-public-input-cloud-"+d.Provider, "Untrusted-input workflow declares potential cloud access", d.Condition, now)
				f.ID += ":job:" + d.Job + ":" + strconv.Itoa(d.Step)
				f.Metadata["provider"] = d.Provider
				f.Metadata["credential_step"] = strconv.Itoa(d.Step)
				f.Metadata["target"] = d.Target
				f.Metadata["oidc"] = d.OIDC
				if d.UnresolvedTarget {
					f.Metadata["target_resolution"] = "unknown"
				}
				f.Metadata["credential"] = "cloud_identity_login"
				if d.Federated && d.OIDC == "requested" {
					f.Metadata["credential"] = "cloud_identity_oidc"
				}
				pathEvidence(&f, w, d.Job, d.Untrusted, snapshot.Coverage)
				findings = append(findings, f)
			}
			// Keep the existing AWS/GCP join inputs, but retain unknown declarations
			// and execution conditions on the workflow node above.
			if !d.Resolved || d.Condition == "disabled" {
				continue
			}
			decl := iac.DeclaredCIAccess{Provider: d.Provider, WorkflowPath: w.Path, Resolved: true}
			if d.Provider == "aws" {
				decl.TargetARN = d.Target
			}
			if d.Provider == "gcp" {
				decl.TargetSA = d.Target
			}
			if d.Provider == "aws" || d.Provider == "gcp" {
				projected := iac.ProjectDeclaredCIAccess([]iac.DeclaredCIAccess{decl}, r.FullName, now)
				for i := range projected {
					projected[i].Metadata["workflow_id"] = wid
					projected[i].Metadata["condition"] = d.Condition
					projected[i].Metadata["coverage"] = snapshot.Coverage
					projected[i].ID += ":" + digest(wid+d.Job)
					projected[i].Metadata["evidence"] = "declaration"
					projected[i] = repositoryScoped(projected[i], r)
				}
				assets = append(assets, projected...)
			}
		}
	}
	return assets, edges, findings
}

// cloudPathPotential is the workflow half of a cloud path finding. A login that
// federates through GitHub OIDC obtains nothing unless the job's effective
// permissions grant id-token: write. Static credentials do not need it.
func cloudPathPotential(d iac.WorkflowCloud) bool {
	return d.PublicInput && d.UntrustedExecution && d.Condition != "disabled" && (!d.Federated || d.OIDC == "requested")
}

// pathEvidence records why a path finding fired: trigger names, step positions
// and context names, never the content of a step or a credential.
func pathEvidence(f *finding.Finding, w iac.WorkflowSupplyChain, job string, untrusted *iac.WorkflowUntrusted, coverage string) {
	f.Metadata["public_input_triggers"] = jsonString(w.PublicInputTriggers)
	f.Metadata["job"] = job
	f.Metadata["workflow_coverage"] = coverage
	if untrusted != nil {
		f.Metadata["untrusted_step"] = strconv.Itoa(untrusted.Step)
		f.Metadata["untrusted_reason"] = untrusted.Reason
		f.Metadata["untrusted_evidence"] = untrusted.Evidence
	}
}

func resolveObservedTokenScope(baseURL string, r repo, t iac.WorkflowToken, id string, idx appScopeIndex) ([]asset.Edge, int, string, map[string]string) {
	if t.Condition == "disabled" {
		return nil, 0, "disabled", nil
	}
	app := t.AppID
	if t.ClientID != "" {
		app = t.ClientID
	}
	if app == "" || t.Owner == "" || t.Scope == "unknown" || t.PermissionScope == "unknown" {
		return nil, 0, "unknown", nil
	}
	matches := idx.Installations[app+"@"+strings.ToLower(t.Owner)]
	if len(matches) != 1 {
		return nil, 0, "unknown", nil
	}
	install := matches[0]
	if install.SuspendedAt != nil {
		return nil, 0, "suspended", nil
	}
	effective := install.Permissions
	if t.PermissionScope == "selected" {
		effective = map[string]string{}
		for permission, level := range t.Permissions {
			grant := install.Permissions[permission]
			if level == "none" {
				continue
			}
			if permissionRank(grant) < permissionRank(level) || permissionRank(grant) < 1 {
				return nil, 0, "exceeds_grant", nil
			}
			effective[permission] = level
		}
	}
	if t.Scope == "installation" {
		count := idx.PrivateCounts[install.ID]
		if r.Visibility == "private" && idx.Members[install.ID][strings.ToLower(r.FullName)] {
			count--
		}
		edge := visibilityEdge(id, "github_app_token_scope", visibilityID(baseURL, "grant", idx.GrantKeys[install.ID]), "github_app_grant", "github_token_grant", "potential_path", install.Membership)
		edge.Properties["permissions"] = jsonString(effective)
		return []asset.Edge{edge}, count, "installation", effective
	}
	targets := []string{r.FullName}
	if t.Scope == "selected" {
		targets = nil
		for _, name := range t.Repositories {
			targets = append(targets, t.Owner+"/"+name)
		}
	}
	if len(targets) > 500 {
		return nil, 0, "unknown", effective
	}
	var edges []asset.Edge
	privateCount := 0
	resolution := "resolved"
	seen := map[string]bool{}
	for _, target := range targets {
		key := strings.ToLower(target)
		if seen[key] {
			continue
		}
		seen[key] = true
		targetRepo, exists := idx.Repositories[key]
		if !exists || !idx.Members[install.ID][key] {
			resolution = "membership_unknown"
			continue
		}
		if targetRepo.Visibility == "private" && !strings.EqualFold(targetRepo.FullName, r.FullName) {
			privateCount++
		}
		edge := visibilityEdge(id, "github_app_token_scope", targetRepo.FullName, "github_repo", "github_token_repository", "potential_path", install.Membership)
		edge.Properties["permissions"] = jsonString(effective)
		edges = append(edges, edge)
	}
	return edges, privateCount, resolution, effective
}
func repositoryContentAccess(permissions map[string]string) bool {
	return permissions["contents"] == "read" || permissions["contents"] == "write" || permissions["administration"] == "write"
}
func workflowPathFinding(id, typ string, r repo, path, check, title, condition string, now time.Time) finding.Finding {
	severity := finding.SeverityHigh
	if r.Visibility != "public" {
		severity = finding.SeverityMedium
	}
	return finding.Finding{ID: check + ":" + id, Source: "supply_chain", Type: "potential_attack_path", Severity: severity, Title: title, ResourceID: id, ResourceType: typ, ResourceName: r.FullName, Region: "global", CheckID: check, DetectedAt: now,
		Description: "Static workflow declarations combine a public-input trigger, a potential untrusted execution step, and credential access. Credential validity, execution order, environment approvals, runtime conditions and successful execution are unverified. This is a potential path, not confirmed compromise.",
		Remediation: "Isolate untrusted execution from credential-bearing jobs; use the narrowest repository and permission scope, and verify runtime conditions and environment protections.",
		Metadata:    map[string]string{"repo": r.FullName, "source_visibility": r.Visibility, "source_is_fork": strconv.FormatBool(r.Fork), "workflow_path": path, "condition": condition, "evidence": "potential_path", "execution": "unverified"}}
}

func resolveTokenScope(baseURL string, r repo, t iac.WorkflowToken, id string, idx appScopeIndex, coverage string) ([]asset.Edge, int, string, map[string]string) {
	edges, count, resolution, permissions := resolveObservedTokenScope(baseURL, r, t, id, idx)
	app := t.AppID
	if t.ClientID != "" {
		app = t.ClientID
	}
	matches := idx.Installations[app+"@"+strings.ToLower(t.Owner)]
	if len(matches) == 1 && (matches[0].Coverage != "observed" || coverage != "complete" || matches[0].Membership == "unknown" || matches[0].Membership == "partial") {
		for i := range edges {
			edges[i].Properties["coverage"] = "unknown"
		}
		if matches[0].Coverage == "observed" && coverage == "complete" && (t.Scope == "installation" || (t.Scope == "current" && idx.Members[matches[0].ID][strings.ToLower(r.FullName)])) {
			return edges, 0, "unknown", permissions
		}
		return edges, 0, "unknown", nil
	}
	return edges, count, resolution, permissions
}

func tokenScopeID(workflowID string, t iac.WorkflowToken, idx appScopeIndex) string {
	app := t.AppID
	if t.ClientID != "" {
		app = t.ClientID
	}
	version := "unresolved"
	if matches := idx.Installations[app+"@"+strings.ToLower(t.Owner)]; len(matches) == 1 {
		version = idx.GrantKeys[matches[0].ID]
	}
	return workflowID + ":token:" + t.Job + ":" + strconv.Itoa(t.Step) + ":" + digest(version)
}

func knownRepoVisibility(v string) bool { return v == "public" || v == "private" || v == "internal" }

func permissionRank(level string) int {
	switch level {
	case "read":
		return 1
	case "write":
		return 2
	case "admin":
		return 3
	case "none":
		return 0
	default:
		return -1
	}
}
