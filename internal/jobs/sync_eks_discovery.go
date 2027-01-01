package jobs

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/rs/zerolog"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func (w *SyncWorker) reconcileEKSChildren(ctx context.Context, logger zerolog.Logger, c connector.Connector, res collect.Result, collectionPartial bool) {
	if c.Type != connector.TypeAWS || c.Config[connector.ConfigKeyDiscoverEKS] != "true" {
		return
	}
	clusters, regions, complete := eksReconciliationInput(c, res, collectionPartial)
	if complete {
		covered, err := w.connectors.EKSRetirementCovered(ctx, c.ID, regions)
		if err != nil {
			logger.Warn().Err(err).Msg("EKS retirement coverage could not be checked")
		}
		complete = err == nil && covered
	}
	out, err := w.connectors.ReconcileDiscoveredEKS(ctx, c.ID, clusters, complete)
	if err != nil {
		logger.Warn().Err(err).Msg("EKS discovery reconciliation failed; the next sync retries")
	}
	if len(out.CreatedIDs) == 0 {
		return
	}
	client, cerr := river.ClientFromContextSafely[pgx.Tx](ctx)
	if cerr != nil {
		logger.Warn().Err(cerr).Msg("EKS child sync not enqueued; the next sweep picks it up")
		return
	}
	for _, id := range out.CreatedIDs {
		if _, err := client.Insert(ctx, SyncConnectorArgs{ConnectorID: id, Trigger: syncTriggerPeriodic}, nil); err != nil {
			logger.Warn().Err(err).Str("connector_id", id).Msg("EKS child sync not enqueued; the next sweep picks it up")
		}
	}
}

// eksReconciliationInput retains the collector's original partial flag: a
// later coverage-gap classification must not turn unread regions into absence.
func eksReconciliationInput(c connector.Connector, res collect.Result, partial bool) ([]connector.DiscoveredEKSCluster, map[string]string, bool) {
	var clusters []connector.DiscoveredEKSCluster
	delivered := make(map[deliveredKey]int)
	for _, a := range res.Assets {
		if a.Type == "eks_cluster" {
			clusters = append(clusters, connector.DiscoveredEKSCluster{ARN: a.ID, Name: a.Name, Region: a.Region})
			delivered[deliveredKey{account: a.AccountID, region: a.Region, typ: a.Type}]++
		}
	}
	regions := make(map[string]string)
	for _, proof := range res.CompletedEnumerations {
		if region, ok := strings.CutSuffix(proof.Scope, "/eks:clusters"); ok && proof.Account != "" && proof.Count >= 0 && delivered[deliveredKey{account: proof.Account, region: region, typ: "eks_cluster"}] >= proof.Count {
			regions[region] = proof.Account
		}
	}
	complete := !partial && len(res.ReadScopes) > 0 && len(res.UnreadScopes) == 0 && len(res.UnreachableScopes) == 0 && c.Config["excluded_regions"] == "" && len(regions) > 0
	for _, scope := range res.ReadScopes {
		if scope != "global services" && regions[scope] == "" {
			complete = false
		}
	}
	return clusters, regions, complete
}
