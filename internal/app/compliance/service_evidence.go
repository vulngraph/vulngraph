package compliance

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// Connectors lists the configured connectors. connector.Service implements
// it; the rollup reads it to know which clouds SHOULD have evidence, so a
// cloud whose connector never produced an asset is in scope and unknown,
// not silently out of scope.
type Connectors interface {
	List(ctx context.Context, enabledOnly bool) ([]connector.Connector, error)
}

// collectorProviders maps a collecting connector type to the providers whose
// inventory it refreshes. aws_org is absent: it lists accounts and manages
// one aws connector per account, which carry the collection. Google Workspace
// collects human identities as provider "google", which google-user-no-2sv
// reads (CIS GCP 1.3); Okta collects groups and human identities as "okta".
// A provider missing here reads as inventory no connector refreshes, so its
// checks can never count as evaluated and its cloud reads stale.
var collectorProviders = map[connector.Type][]string{
	connector.TypeAWS:             {"aws"},
	connector.TypeGCP:             {"gcp"},
	connector.TypeAzure:           {"azure"},
	connector.TypeOCI:             {"oci"},
	connector.TypeKubernetes:      {"kubernetes"},
	connector.TypeGitHub:          {"github"},
	connector.TypeCloudflare:      {"cloudflare"},
	connector.TypeGoogleWorkspace: {"google"},
	connector.TypeOkta:            {"okta"},
	// The demo connector collects a fictional AWS account and its GitHub org.
	connector.TypeDemo: {"aws", "github"},
}

// cloudEvidence derives, per provider, whether the inventory can vouch for
// it. A cloud is stale when any of its enabled connectors has gone longer
// than connector.DefaultStaleAfter (24h) without a successful sync, never
// succeeded, or keeps finishing Partial (connector.PartiallyStale) — the
// health signals the Connectors page already shows. A cloud with a
// connector but no inventory, or inventory no enabled connector refreshes,
// is stale too.
func cloudEvidence(conns []connector.Connector, inventory map[string]bool, now time.Time) map[string]CloudEvidence {
	out := map[string]CloudEvidence{}
	never := map[string]bool{}
	for _, c := range conns {
		if !c.Enabled {
			continue
		}
		for _, p := range collectorProviders[c.Type] {
			ce := out[p]
			ce.Provider = p
			ce.Connectors++
			if reason := connectorStaleReason(c, now); reason != "" {
				ce.Stale = true
				sc := StaleConnector{ID: c.ID, Name: c.Name, Reason: reason, PartialStreak: c.PartialStreak, Note: c.SyncError,
					LatestFailed: c.SyncStatus == connector.SyncError}
				if c.LastSuccessAt != nil {
					sc.LastSuccessAt = *c.LastSuccessAt
				}
				if c.LastSyncedAt != nil {
					sc.LastAttemptAt = *c.LastSyncedAt
				}
				ce.StaleConnectors = append(ce.StaleConnectors, sc)
			}
			ce.ExcludedRegions = append(ce.ExcludedRegions, excludedRegions(c)...)
			switch {
			case c.LastSuccessAt == nil:
				never[p] = true
			case ce.EvidenceAsOf.IsZero() || c.LastSuccessAt.Before(ce.EvidenceAsOf):
				ce.EvidenceAsOf = *c.LastSuccessAt
			}
			out[p] = ce
		}
	}
	for p := range inventory {
		ce := out[p]
		ce.Provider = p
		ce.HasInventory = true
		out[p] = ce
	}
	for p, ce := range out {
		if never[p] {
			ce.EvidenceAsOf, ce.Stale = time.Time{}, true
		}
		switch {
		case ce.Connectors == 0:
			ce.Stale, ce.StaleReason = true, StaleNoConnector
		case !ce.HasInventory:
			ce.Stale, ce.StaleReason = true, StaleNoInventory
		}
		slices.SortFunc(ce.StaleConnectors, func(a, b StaleConnector) int { return strings.Compare(a.Name+a.ID, b.Name+b.ID) })
		slices.SortFunc(ce.ExcludedRegions, func(a, b ExcludedRegion) int {
			return strings.Compare(a.Region+a.ConnectorName+a.ConnectorID, b.Region+b.ConnectorName+b.ConnectorID)
		})
		out[p] = ce
	}
	return out
}

// excludedRegions is the regions an enabled connector's last successful sync
// left out as a known coverage gap.
func excludedRegions(c connector.Connector) []ExcludedRegion {
	out := make([]ExcludedRegion, 0, len(c.UnreachableRegions)+len(c.ExcludedRegions))
	for _, r := range c.UnreachableRegions {
		out = append(out, ExcludedRegion{ConnectorID: c.ID, ConnectorName: c.Name, Region: r, Reason: ExcludedUnreachable})
	}
	for _, r := range c.ExcludedRegions {
		out = append(out, ExcludedRegion{ConnectorID: c.ID, ConnectorName: c.Name, Region: r, Reason: ExcludedByAdmin})
	}
	return out
}

// SweepAllowance is how far a live asset's last_seen may trail its
// connector's latest successful, complete sync. last_seen is stamped when a
// sweep writes, and an unchanged set is written at most every
// asset.RestampWriteInterval, with up to a sync backoff between sweeps
// (TestRestampWriteIntervalFitsEveryStampReader pins that it covers both).
// A row further behind was not seen by that sync.
const SweepAllowance = connector.DefaultStaleAfter + asset.RestampWriteInterval

// connectorSweeps is, per healthy connector whose latest sync completed in
// full (connectorStaleReason "", PartialStreak 0), the cutoff before which an
// asset row it wrote was not seen by that sync. A partial sync still moves
// last_success_at although it skipped scopes, so after two partials that
// skipped a region a cutoff from it would drop that region's live rows and
// read their control as passing: only a complete sync vouches for every
// scope. A stale, partial or never-synced connector gives none: what its sync
// did not read is no evidence of deletion.
func connectorSweeps(conns []connector.Connector, now time.Time) []ConnectorSweep {
	var out []ConnectorSweep
	for _, c := range conns {
		// A row with no prov_connector_id reads as "", which no connector is.
		if c.ID == "" || !c.Enabled || c.LastSuccessAt == nil || c.PartialStreak != 0 || connectorStaleReason(c, now) != "" {
			continue
		}
		unread := append(slices.Clip(c.ExcludedRegions), c.UnreachableRegions...)
		out = append(out, ConnectorSweep{ConnectorID: c.ID, Before: c.LastSuccessAt.Add(-SweepAllowance), Unread: unread})
	}
	return out
}

// connectorExclusions is, per enabled connector, the regions its admin
// excluded: the set whose findings compliance leaves out (cmd/graph's
// excludedFindingScopes reads the same field of the same list), whatever the
// connector's health, so a row there never gives a check evaluated credit.
func connectorExclusions(conns []connector.Connector) []ConnectorRegions {
	var out []ConnectorRegions
	for _, c := range conns {
		if c.ID != "" && c.Enabled && len(c.ExcludedRegions) > 0 {
			out = append(out, ConnectorRegions{ConnectorID: c.ID, Regions: c.ExcludedRegions})
		}
	}
	return out
}

// connectorStaleReason is why an enabled connector cannot vouch for its
// cloud's inventory, or "" when it can. A never-synced connector is stale from
// the start (cloudEvidence has always read it so), before Stale's 24h grace.
func connectorStaleReason(c connector.Connector, now time.Time) string {
	switch {
	case c.LastSuccessAt == nil:
		return StaleNeverSynced
	case c.Stale(now, connector.DefaultStaleAfter):
		return StaleNoRecentSuccess
	case c.PartiallyStale(connector.DefaultPartialStreakThreshold):
		return StalePartial
	}
	return ""
}

// sortedClouds is the clouds in provider order, for the response.
func sortedClouds(m map[string]CloudEvidence) []CloudEvidence {
	out := make([]CloudEvidence, 0, len(m))
	for _, ce := range m {
		out = append(out, ce)
	}
	slices.SortFunc(out, func(a, b CloudEvidence) int { return strings.Compare(a.Provider, b.Provider) })
	return out
}

// clouds is every cloud's evidence health, from the configured connectors and
// the providers with live inventory. Both views read it, so a cloud's
// has_inventory and stale never depend on which checks a view maps. A
// provider no connector type collects (unattributed packages) is not a cloud.
// conns is the caller's one connector list (s.conns.List), shared with the
// inventory sweep cutoffs.
func (s *Service) clouds(ctx context.Context, conns []connector.Connector) (map[string]CloudEvidence, error) {
	providers, err := s.inventory.Providers(ctx)
	if err != nil {
		return nil, fmt.Errorf("clouds: %w", err)
	}
	inventory := map[string]bool{}
	for _, p := range providers {
		if collectedProviders[p] {
			inventory[p] = true
		}
	}
	return cloudEvidence(conns, inventory, s.now()), nil
}

// collectedProviders is every provider some connector type collects.
var collectedProviders = func() map[string]bool {
	out := map[string]bool{}
	for _, ps := range collectorProviders {
		for _, p := range ps {
			out[p] = true
		}
	}
	return out
}()
