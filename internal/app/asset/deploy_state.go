package asset

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// DeployState says whether a package or image runs on anything. It is
// tri-state because "no workload edge" is two different facts: nothing runs it,
// or nothing was reading the place it runs.
type DeployState string

const (
	// DeployDeployed: a fresh runs_image workload edge, a VM inventory or a
	// repository deployment link shows something running it.
	DeployDeployed DeployState = "deployed"
	// DeployAbsent: no workload runs it AND every container runtime Vulngraph
	// collects has a workload inventory. Absent from every inventoried runtime,
	// not from the whole world: runtimes no collector reads (containers on EC2
	// hosts, App Runner, Batch) cannot be counted as uninventoried.
	DeployAbsent DeployState = "absent"
	// DeployUnknown: no workload was found, but the answer could be hiding in a
	// runtime nothing inventories, or the walk was cut short or never ran.
	DeployUnknown DeployState = "unknown"
)

// Fan-out caps of the runtime lineage walk, shared by the scorer and the
// respond context. The respond context additionally caps the workloads it lists
// and says so by marking the workload read truncated.
const (
	MaxLineageImages    = 200
	MaxLineageWorkloads = 200
	MaxLineageVMs       = 200
)

// DeployEvidence is what one lineage walk established about a package or image.
type DeployEvidence struct {
	// Lineage: the package is linked to anything at all (a repo, an image, a VM).
	Lineage bool
	// ImageLineage: it is linked to a container image, the lineage whose
	// runtimes WorkloadInventory covers.
	ImageLineage bool
	// Running: some fresh edge shows a workload, VM or deployment running it.
	Running bool
	// Truncated: a fan-out cap cut a walk short, so a missing workload may be
	// among the unvisited.
	Truncated bool
}

// ClassifyDeploy is the one place the deploy state is decided; the scorer and
// the respond context both call it, so they cannot disagree.
func ClassifyDeploy(ev DeployEvidence, inv WorkloadInventory) DeployState {
	switch {
	case ev.Running:
		return DeployDeployed
	case !ev.ImageLineage || ev.Truncated || !inv.Complete():
		return DeployUnknown
	}
	return DeployAbsent
}

// RuntimeProven reports whether a deployed package's walk found every place it
// runs, so the exposure of the workloads it found is the package's exposure:
// it is running (DeployDeployed), no fan-out cap cut the walk short, and, when
// it ships in a container image, every container runtime has a workload
// inventory (an uninventoried EKS cluster may run the image too). Deployed
// alone is not enough: ClassifyDeploy calls a package running somewhere
// deployed whatever the gaps. Must-fix's contained verdict and the finding
// context's measured exposure both need it.
func RuntimeProven(ev DeployEvidence, inv WorkloadInventory) bool {
	return ClassifyDeploy(ev, inv) == DeployDeployed && !ev.Truncated && (!ev.ImageLineage || inv.Complete())
}

// NeedsInventory reports whether deciding ev's deploy state or its runtime
// proof (RuntimeProven) can depend on the workload inventory, so a caller
// reads it only then.
func NeedsInventory(ev DeployEvidence) bool {
	return ev.ImageLineage && !ev.Truncated
}

// Runtime asset types. A managed Kubernetes cluster runs pods the cloud
// collector cannot see: only a Kubernetes connector inventories them, and
// nothing matches an AKS or OKE cluster to one, so those stay unread. An
// image-packaged Lambda function runs an image no collector links to it. ECS
// and Cloud Run are inventoried by their own cloud collectors.
//
// Still uncollected, so never counted as an unread runtime: containers on EC2
// hosts (Docker), App Runner and Batch.
const (
	lambdaType = "lambda_function"
	k8sType    = "k8s_cluster"
	ecsType    = "ecs_cluster"
)

var (
	managedClusterTypes = []string{"eks_cluster", "gke_cluster", "oci_oke_cluster", "azure_aks_cluster"}
	// runtimeTypes are every type the inventory read selects, besides image
	// Lambda functions (selected by package type).
	runtimeTypes = append(append([]string{}, managedClusterTypes...), ecsType, k8sType, "cloudrun_service")
)

const (
	// inventoryGoneAfter is how far behind its scope's newest sighting (see
	// RuntimeScope) a runtime may fall before it is treated as deleted. It is
	// relative: when a connector is down or an account's role is revoked every
	// runtime of that scope ages together and none is gone, so a dead scope
	// cannot drop a live, uninventoried cluster from the gap.
	inventoryGoneAfter = 7 * 24 * time.Hour
	// inventoryCacheTTL bounds how often scoring re-reads the runtime assets;
	// inventoryFailureTTL how long a failed read is remembered, so an outage does
	// not make every enrich worker retry it.
	inventoryCacheTTL   = 5 * time.Minute
	inventoryFailureTTL = 15 * time.Second
	// inventoryLimit bounds the runtime read. Hitting it marks the inventory
	// incomplete: a runtime past the cap is unread.
	inventoryLimit = 5000
)

// RuntimeScope is the population a runtime is judged stale against: one type
// as one connector collected it from one account and region. A connector that
// dies, an account whose role is revoked, or a region the collector can no
// longer read (a region-scoped deny, a disabled opt-in region, a long regional
// outage, a region dropped from the config) ages only its own scope, so its
// runtimes stay "not gone" while another connector, account or region keeps the
// same type fresh. A normal deletion of the only runtime in its region is caught
// by the deletion proof a complete sweep records.
type RuntimeScope struct {
	Type, ConnectorID, AccountID, Region string
}

// ScopeOf is the scope a runtime asset belongs to.
func ScopeOf(a Asset) RuntimeScope {
	return RuntimeScope{Type: a.Type, ConnectorID: a.Metadata["prov_connector_id"], AccountID: a.AccountID, Region: a.Region}
}

// UnreadRuntime is a container runtime with no workload inventory.
type UnreadRuntime struct {
	ID, Name, Type, AccountID, Region string
}

// WorkloadInventory is the estate's workload-inventory coverage. An image is
// digest-addressed and pullable from any account, so coverage is estate-wide:
// one unread runtime anywhere keeps "no workload found" at unknown.
type WorkloadInventory struct {
	// Sources counts fresh inventory sources: ECS clusters whose running images
	// and standalone tasks were read, Kubernetes clusters connected to a
	// Kubernetes connector, Cloud Run services.
	Sources int
	// SourceAccounts is the account of each counted source, index-free: what
	// In scopes Sources by.
	SourceAccounts []string
	// Unread lists the runtimes nothing inventories.
	Unread []UnreadRuntime
	// Truncated: the runtime read hit its cap, so more runtimes may be unread.
	Truncated bool
}

func (w *WorkloadInventory) addSource(a Asset) {
	w.Sources++
	w.SourceAccounts = append(w.SourceAccounts, a.AccountID)
}

// Complete reports whether an absent workload edge is an observation: at least
// one inventory source exists, the read was whole, and no detected runtime
// lacks an inventory. With no source at all nothing was observing anything.
func (w WorkloadInventory) Complete() bool {
	return w.Sources > 0 && !w.Truncated && len(w.Unread) == 0
}

// In is the coverage as an account-limited caller may see it: only the
// sources and unread runtimes of its accounts. Such a caller is shown only the
// workloads of its accounts, so a runtime elsewhere (or one with no account)
// can neither hide a workload it would be shown nor be named to it, and a
// source elsewhere observes nothing it would be shown: with no source in its
// accounts, "runs on nothing" stays unknown. Truncated is estate-wide and
// names nothing. No accounts means the whole estate.
func (w WorkloadInventory) In(accounts []string) WorkloadInventory {
	if len(accounts) == 0 {
		return w
	}
	out := WorkloadInventory{Truncated: w.Truncated}
	for _, acct := range w.SourceAccounts {
		if slices.Contains(accounts, acct) {
			out.Sources++
			out.SourceAccounts = append(out.SourceAccounts, acct)
		}
	}
	for _, u := range w.Unread {
		if slices.Contains(accounts, u.AccountID) {
			out.Unread = append(out.Unread, u)
		}
	}
	return out
}

// Gap is the operator-readable coverage statement, empty when Complete.
func (w WorkloadInventory) Gap() string {
	switch {
	case w.Truncated:
		return "the runtime inventory read was cut short"
	case len(w.Unread) > 0:
		counts := map[string]int{}
		for _, u := range w.Unread {
			counts[u.Type]++
		}
		types := make([]string, 0, len(counts))
		for t := range counts {
			types = append(types, t)
		}
		sort.Strings(types)
		parts := make([]string, len(types))
		for i, t := range types {
			parts[i] = fmt.Sprintf("%d %s", counts[t], runtimeNoun(t, counts[t]))
		}
		return fmt.Sprintf("%d container %s no workload inventory (%s)",
			len(w.Unread), pluralVerb(len(w.Unread), "runtime has", "runtimes have"), strings.Join(parts, ", "))
	case w.Sources == 0:
		return "no workload inventory source exists (no ECS, Kubernetes or Cloud Run inventory)"
	}
	return ""
}

// runtimeNouns name the container runtimes Gap counts, singular and plural.
var runtimeNouns = map[string][2]string{
	"eks_cluster":       {"EKS cluster", "EKS clusters"},
	"gke_cluster":       {"GKE cluster", "GKE clusters"},
	"oci_oke_cluster":   {"OKE cluster", "OKE clusters"},
	"azure_aks_cluster": {"AKS cluster", "AKS clusters"},
	ecsType:             {"ECS cluster", "ECS clusters"},
	k8sType:             {"Kubernetes cluster", "Kubernetes clusters"},
	"cloudrun_service":  {"Cloud Run service", "Cloud Run services"},
	lambdaType:          {"Lambda function", "Lambda functions"},
}

// runtimeNoun names n runtimes of type t in plain words.
func runtimeNoun(t string, n int) string {
	nouns, ok := runtimeNouns[t]
	if !ok {
		return strings.ReplaceAll(t, "_", " ")
	}
	if n == 1 {
		return nouns[0]
	}
	return nouns[1]
}

func pluralVerb(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// BuildWorkloadInventory derives the coverage from the runtime assets by type.
// Pure, so the matrix of cases is table-testable. highWater is each type's
// newest last_seen per scope and deleted the ids with a deletion proof that
// no later observation contradicts; together they decide which stale runtimes
// are gone. A source counts only while fresh by the
// edge freshness window, because the runs_image edges it vouches for expire then.
func BuildWorkloadInventory(byType map[string][]Asset, now time.Time, highWater map[RuntimeScope]time.Time, deleted map[string]bool, truncated bool) WorkloadInventory {
	fresh := func(a Asset) bool { return a.LastSeen.After(now.Add(-graphschema.EdgeFreshnessWindow)) }
	gone := func(a Asset) bool {
		hw := highWater[ScopeOf(a)]
		return deleted[a.ID] || (!hw.IsZero() && a.LastSeen.Before(hw.Add(-inventoryGoneAfter)))
	}
	unread := func(a Asset) UnreadRuntime {
		return UnreadRuntime{ID: a.ID, Name: a.Name, Type: a.Type, AccountID: a.AccountID, Region: a.Region}
	}

	inv := WorkloadInventory{Truncated: truncated}
	issuers := map[string]bool{}
	clusterIDs := map[string]bool{}
	for _, a := range byType[k8sType] {
		if !fresh(a) {
			// A connector gone quiet no longer vouches for the pods it read.
			if !gone(a) {
				inv.Unread = append(inv.Unread, unread(a))
			}
			continue
		}
		inv.addSource(a)
		if iss := normalizeIssuer(a.Metadata["oidc_issuer"]); iss != "" {
			issuers[iss] = true
		}
		if id := a.Metadata["cloud_cluster_id"]; id != "" {
			clusterIDs[id] = true
		}
	}
	for _, a := range byType[ecsType] {
		switch {
		case gone(a):
		case fresh(a) && a.Metadata["standalone_tasks"] == "0":
			// Written only when the running-task listing succeeded, and standalone
			// tasks have no runs_image edge, so only zero vouches for the cluster.
			inv.addSource(a)
		default:
			inv.Unread = append(inv.Unread, unread(a))
		}
	}
	for _, a := range byType["cloudrun_service"] {
		switch {
		case fresh(a):
			inv.addSource(a)
		case !gone(a):
			inv.Unread = append(inv.Unread, unread(a))
		}
	}
	for _, t := range managedClusterTypes {
		for _, c := range byType[t] {
			if gone(c) {
				continue
			}
			if iss := normalizeIssuer(c.Metadata["oidc_issuer"]); (iss != "" && issuers[iss]) || clusterIDs[c.ID] {
				continue
			}
			inv.Unread = append(inv.Unread, unread(c))
		}
	}
	for _, fn := range byType[lambdaType] {
		if !gone(fn) {
			inv.Unread = append(inv.Unread, unread(fn))
		}
	}
	return inv
}

// normalizeIssuer compares an EKS cluster's OIDC issuer URL with the one a
// Kubernetes connector discovered, whatever scheme, case or trailing slash.
func normalizeIssuer(issuer string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(issuer), "https://"), "/")
}

// inventoryCache memoizes the last WorkloadInventory read, and a recent failure.
type inventoryCache struct {
	mu     sync.Mutex
	at     time.Time
	last   WorkloadInventory
	err    error
	flight singleflight.Group
}

// cached returns the remembered result while it is fresh. Held only briefly:
// the read itself runs outside the lock.
func (c *inventoryCache) cached(now time.Time) (WorkloadInventory, error, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.at.IsZero():
	case c.err == nil && now.Sub(c.at) < inventoryCacheTTL:
		return c.last, nil, true
	case c.err != nil && now.Sub(c.at) < inventoryFailureTTL:
		return WorkloadInventory{}, c.err, true
	}
	return WorkloadInventory{}, nil, false
}

// WorkloadInventory reads the estate's workload-inventory coverage. A failed
// read is an error, never an empty inventory: callers must not read it as
// "nothing runs anywhere". Concurrent callers share one read.
func (s *Service) WorkloadInventory(ctx context.Context) (WorkloadInventory, error) {
	if inv, err, ok := s.inventory.cached(s.now()); ok {
		return inv, err
	}
	v, err, _ := s.inventory.flight.Do("inventory", func() (any, error) {
		// The read is shared, so it must not die with the first caller's context.
		readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		inv, err := s.readWorkloadInventory(readCtx)
		s.inventory.mu.Lock()
		s.inventory.at, s.inventory.last, s.inventory.err = s.now(), inv, err
		s.inventory.mu.Unlock()
		return inv, err
	})
	if err != nil {
		return WorkloadInventory{}, err
	}
	return v.(WorkloadInventory), nil
}

func (s *Service) readWorkloadInventory(ctx context.Context) (WorkloadInventory, error) {
	assets, truncated, err := s.repo.ListRuntimeAssets(ctx, inventoryLimit)
	if err != nil {
		return WorkloadInventory{}, fmt.Errorf("WorkloadInventory: %w", err)
	}
	now := s.now()
	byType := map[string][]Asset{}
	var stale []string
	for _, a := range assets {
		byType[a.Type] = append(byType[a.Type], a)
		if !a.LastSeen.After(now.Add(-graphschema.EdgeFreshnessWindow)) {
			stale = append(stale, a.ID)
		}
	}
	var highWater map[RuntimeScope]time.Time
	deleted := map[string]bool{}
	if len(stale) > 0 {
		var err error
		if highWater, err = s.repo.RuntimeHighWaters(ctx); err != nil {
			return WorkloadInventory{}, fmt.Errorf("WorkloadInventory: %w", err)
		}
		if deleted, err = s.VerifyDeletedAssets(ctx, stale); err != nil {
			return WorkloadInventory{}, fmt.Errorf("WorkloadInventory: deletion proofs: %w", err)
		}
	}
	return BuildWorkloadInventory(byType, now, highWater, deleted, truncated), nil
}

// ImageRunners is the workloads a set of images runs on, from fresh runs_image
// edges. Shared by the scorer and the respond context.
type ImageRunners struct {
	// Workloads are the distinct running workloads (id and type).
	Workloads []Edge
	// Truncated: an image or workload cap cut the walk short.
	Truncated bool
}

// SourceReader is the bounded endpoint read ImageRunnersOf needs.
type SourceReader interface {
	LineageSources(ctx context.Context, ids []string, edgeType string, limit int) ([]Edge, bool, error)
}

// ImageRunnersOf walks container_image ← runs_image ← workload for at most
// maxImages images and maxWorkloads workloads in one batched read. A missing
// workload on a truncated walk is a sample, never absence.
func ImageRunnersOf(ctx context.Context, r SourceReader, imageIDs []string, maxImages, maxWorkloads int) (ImageRunners, error) {
	out := ImageRunners{Truncated: len(imageIDs) > maxImages}
	if out.Truncated {
		imageIDs = imageIDs[:maxImages]
	}
	edges, truncated, err := r.LineageSources(ctx, imageIDs, "runs_image", maxWorkloads)
	if err != nil {
		return ImageRunners{}, fmt.Errorf("ImageRunnersOf: %w", err)
	}
	out.Truncated = out.Truncated || truncated
	seen := map[string]bool{}
	for _, e := range edges {
		if e.SrcID == "" || seen[e.SrcID] {
			continue
		}
		seen[e.SrcID] = true
		out.Workloads = append(out.Workloads, Edge{SrcID: e.SrcID, SrcType: e.SrcType})
	}
	return out, nil
}
