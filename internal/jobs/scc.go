package jobs

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// SCCFetcher pulls active threat findings from GCP Security Command Center.
// *scc.Fetcher implements it; tests fake it. A nil-error Fetch is the complete
// listing: every page was read. Scope names that listing (the organization) —
// stable across fetches, and distinct for a different organization.
type SCCFetcher interface {
	Fetch(ctx context.Context) ([]finding.Finding, error)
	Scope() string
}

// sccSource and sccThreatType are what internal/intel/scc records its findings
// under.
const (
	sccSource     = "gcp_scc"
	sccThreatType = "threat"
)

// GCEInstanceLister lists gce_instance assets. asset.Service implements it.
type GCEInstanceLister interface {
	ListByType(ctx context.Context, assetType string, limit int) ([]asset.Asset, error)
}

// gceInstanceListLimit bounds the resolver's inventory snapshot.
const gceInstanceListLimit = 20000

// gceIDResolver indexes inventory-proven SCC aliases for a short TTL. Named
// instances under textual project IDs already use the inventory's zonal key.
type gceIDResolver struct {
	Lister GCEInstanceLister

	aliases  map[string]string // conflicting aliases have an empty value
	loadedAt time.Time
	now      func() time.Time
}

func newGCEIDResolver(lister GCEInstanceLister) *gceIDResolver {
	return &gceIDResolver{Lister: lister, now: time.Now}
}

func decimalID(id string) bool {
	return id != "" && strings.Trim(id, "0123456789") == ""
}

func (r *gceIDResolver) resolve(ctx context.Context, resourceID string) (string, bool) {
	parts := strings.Split(resourceID, "/")
	if len(parts) == 3 && !decimalID(parts[0]) && !decimalID(parts[2]) {
		return resourceID, true
	}
	const ttl = 10 * time.Minute
	if r.aliases == nil || r.now().Sub(r.loadedAt) > ttl {
		instances, err := r.Lister.ListByType(ctx, "gce_instance", gceInstanceListLimit)
		if err == nil {
			r.aliases = gceAliases(instances)
			r.loadedAt = r.now()
		}
	}
	id := r.aliases[resourceID]
	return id, id != ""
}

func gceAliases(instances []asset.Asset) map[string]string {
	aliases := make(map[string]string, len(instances))
	add := func(key, id string) {
		if prev, ok := aliases[key]; ok && prev != id {
			aliases[key] = ""
		} else {
			aliases[key] = id
		}
	}
	for _, a := range instances {
		parts := strings.Split(a.ID, "/")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			continue
		}
		project, zone, name := parts[0], parts[1], parts[2]
		num := a.Metadata["gcp_instance_id"]
		projects := []string{project}
		if alias := a.Metadata["gcp_project_number"]; decimalID(alias) && alias != "0" && alias != project {
			projects = append(projects, alias)
		}
		for _, p := range projects {
			if decimalID(p) {
				add(p+"/"+zone+"/"+name, a.ID)
			}
			if decimalID(num) && num != "0" {
				add(p+"/"+zone+"/"+num, a.ID)
				// Legacy zone-less SCC keys are safe only with an uncapped listing
				// and a single distinct inventory match in that project.
				if len(instances) < gceInstanceListLimit {
					add(p+"/"+num, a.ID)
				}
			}
		}
	}
	return aliases
}

// RefreshSCCArgs pulls the org's active SCC THREAT findings and records them.
type RefreshSCCArgs struct{}

func (RefreshSCCArgs) Kind() string { return "refresh_scc" }

// InsertOpts: singleton with 3 attempts (periodicSingletonOpts).
func (RefreshSCCArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueEnrich, 3)
}

// SCCWorker fetches SCC threat findings and records them — a provider-native
// findings feed (like KEV/OSV), since SCC is org-scoped rather than per-asset.
type SCCWorker struct {
	river.WorkerDefaults[RefreshSCCArgs]
	fetcher  SCCFetcher
	findings FindingStore
	// gceResolver rewrites a gce_instance finding's numeric-ID resource_id to
	// the real asset ID before it is ever persisted, so every downstream
	// resource-ID lookup (reach, blast radius, enrich) just works — nil disables
	// resolution (existing tests construct SCCWorker directly without it).
	gceResolver *gceIDResolver
	// closer resolves the stored threat findings a complete fetch no longer
	// lists (closeUnlistedFindings); nil disables it.
	closer providerFindingReconciler
}

// Timeout overrides River's default 1-minute timeout. SCC org-scoped fetches
// can pull thousands of findings across many pages; 5 minutes gives ample headroom.
func (SCCWorker) Timeout(_ *river.Job[RefreshSCCArgs]) time.Duration {
	return 5 * time.Minute
}

func (w *SCCWorker) Work(ctx context.Context, _ *river.Job[RefreshSCCArgs]) error {
	found, err := w.fetcher.Fetch(ctx)
	if err != nil {
		w.recordUnread(ctx, err)
		return fmt.Errorf("Work: fetch scc: %w", err)
	}
	unresolved := 0
	if w.gceResolver != nil {
		for i := range found {
			if found[i].ResourceType != "gce_instance" {
				continue
			}
			if realID, ok := w.gceResolver.resolve(ctx, found[i].ResourceID); ok {
				found[i].ResourceID = realID
			} else {
				unresolved++
			}
		}
	}
	if unresolved > 0 {
		log.FromContext(ctx).Warn().Int("unresolved", unresolved).
			Msg("scc: some gce_instance findings could not be matched to a collected instance; original scoped resource_id retained")
	}
	// The fetch is SCC's whole ACTIVE THREAT listing for the organization, so
	// a stored finding it no longer returns went inactive in SCC (or stopped
	// being a threat): it is closed as provider_closed below, only after this
	// fetch's findings are stored open, and only for findings this listing
	// produced (their provenance is the fetcher's scope).
	scope := w.fetcher.Scope()
	stampFindingProvenance(found, scope)
	if len(found) > 0 {
		if err := w.findings.RecordObserved(ctx, found); err != nil {
			return fmt.Errorf("Work: record scc findings: %w", err)
		}
		enqueueEnrich(ctx, found)
	}
	if w.closer != nil {
		closeUnlistedFindings(ctx, w.closer, unlistedFeed{
			name: "scc", source: sccSource, typ: sccThreatType, provenance: scope,
			inScope: func(string) bool { return true },
		}, findingIDs(found))
		w.closeUnread(ctx)
	}
	log.FromContext(ctx).Info().Int("findings", len(found)).Msg("scc threat findings refreshed")
	return nil
}

// sccUnreadCheckID names the coverage finding a failed SCC fetch opens.
const sccUnreadCheckID = "gcp-scc-listing-unread"

func sccUnreadID(scope string) string { return dbutil.DeterministicID(sccUnreadCheckID, scope) }

// recordUnread opens a coverage finding for a fetch that failed: nothing was
// imported or closed, so SCC threats stay open, those on deleted resources
// included (they are listing-owned), and that must be visible rather than
// read as live threats alone. Best-effort: the job is failing anyway.
func (w *SCCWorker) recordUnread(ctx context.Context, err error) {
	scope := w.fetcher.Scope()
	cov := []finding.Finding{{
		ID:       sccUnreadID(scope),
		Source:   sccSource,
		Type:     "coverage",
		Severity: finding.SeverityLow,
		Title:    "Security Command Center threats of " + scope + " could not be listed",
		Description: "The SCC fetch failed, so no SCC threat was imported or closed. Threats SCC no longer lists stay " +
			"open, including those on resources since deleted, until a fetch succeeds.\n\nReason: " + err.Error(),
		Remediation:  "Grant the SCC principal securitycenter.findings.list on the organization and check the SCC API is enabled.",
		ResourceType: "gcp_organization",
		ResourceID:   scope,
		ResourceName: scope,
		Region:       "global",
		CheckID:      sccUnreadCheckID,
		DetectedAt:   time.Now(),
	}}
	stampFindingProvenance(cov, scope)
	// The usual failure is the fetch running out the job's own deadline, so
	// the record cannot use the job's context: it is already done.
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if rerr := w.findings.RecordObserved(recordCtx, cov); rerr != nil {
		log.FromContext(ctx).Warn().Err(rerr).Msg("scc: listing-unread coverage finding not recorded")
	}
}

// closeUnread resolves the coverage finding once a fetch succeeded.
func (w *SCCWorker) closeUnread(ctx context.Context) {
	stored, err := w.closer.ByIDs(ctx, []string{sccUnreadID(w.fetcher.Scope())})
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("scc: listing-unread coverage finding not read; it closes on a later fetch")
		return
	}
	open := slices.DeleteFunc(stored, finding.Finding.Resolved)
	if len(open) == 0 {
		return
	}
	if err := w.closer.Resolve(ctx, open, finding.ReasonFixed); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("scc: listing-unread coverage finding not resolved; it closes on a later fetch")
	}
}
