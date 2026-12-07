package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
)

type securityGroupReader interface {
	ReadSecurityGroupChange(context.Context, map[string]string, aws.SecurityGroupChange) (collect.Result, error)
}

// The sync worker serializes this observation with full inventory writes.
// A targeted read never advances the connector's successful enumeration clock.
func (w *SyncWorker) refreshSecurityGroup(ctx context.Context, c connector.Connector, collector collect.Collector, change aws.SecurityGroupChange) error {
	reader, ok := collector.(securityGroupReader)
	if !ok || c.Type != connector.TypeAWS {
		return fmt.Errorf("connector %s does not support EC2 rule events", c.ID)
	}
	res, err := reader.ReadSecurityGroupChange(ctx, c.Config, change)
	if err != nil {
		return fmt.Errorf("read security group: %w", err)
	}
	if len(res.Assets) != 1 || res.Assets[0].ID != change.GroupID || res.Assets[0].AccountID != change.Account || res.Assets[0].Region != change.Region || res.Assets[0].Type != "security_group" {
		return fmt.Errorf("unexpected scoped inventory response for %s", change.GroupID)
	}
	ids := []string{change.GroupID}
	prev, err := w.assets.ByIDs(ctx, ids)
	if err != nil {
		return fmt.Errorf("load previous group: %w", err)
	}
	if len(prev) != 1 || prev[0].Metadata["prov_connector_id"] != c.ID || prev[0].AccountID != change.Account || prev[0].Region != change.Region || prev[0].Type != "security_group" {
		return fmt.Errorf("group %s lacks a matching baseline observation", change.GroupID)
	}
	// Other inventory readers can add metadata. Update only fields supplied by
	// the security-group rule observation, preserving their independent evidence.
	a := prev[0]
	changed := map[string]bool{}
	for _, k := range []string{"ingress", "egress", "ingress_rules", "egress_rules"} {
		if a.Metadata[k] != res.Assets[0].Metadata[k] {
			changed[a.ID] = true
		}
		a.Metadata[k] = res.Assets[0].Metadata[k]
	}
	a.LastSeen = res.Assets[0].LastSeen
	// Invalidate before any write: after a partial failure or lost event the
	// next full sweep must repair even a reversal to the previous fingerprint.
	if err := w.connectors.UpdateSyncFingerprint(ctx, c.ID, ""); err != nil {
		return fmt.Errorf("invalidate full sync shortcut: %w", err)
	}
	if changed[a.ID] {
		w.writeAssetChangeLog(ctx, c.ID, []asset.Asset{a}, ids)
	}
	if err = w.assets.IngestAssets(connectorLoadSet(ctx, c.ID), []asset.Asset{a}); err != nil {
		return fmt.Errorf("write group rules: %w", err)
	}
	targets := res.Assets
	stampProvenance(targets, c)
	found := w.checks.Run(targets, time.Now())
	var recorded recordedFindings
	if err = recorded.record(ctx, w.findings, w.suppressions, found, observationDiff(changed), ""); err != nil {
		return err
	}
	recorded.offer(ctx, w.findings)
	stored, err := resolutionCandidates(ctx, w.findings, ids)
	if err != nil {
		return fmt.Errorf("read group findings: %w", err)
	}
	var closed []finding.Finding
	for _, f := range stored {
		check, ok := w.checks.ByID(f.CheckID)
		if ok && f.Source == "cspm" && !f.Resolved() && f.ResourceID == a.ID && check.AppliesTo(targets[0]) && check.Evaluable(targets[0]) && !recorded.emitted[f.ID] {
			closed = append(closed, f)
		}
	}
	if err = w.findings.Resolve(ctx, closed, finding.ReasonFixed); err != nil {
		return fmt.Errorf("resolve group findings: %w", err)
	}
	// Only a fully reconciled observation can update the per-asset comparison.
	// Keep the full aggregate dirty until the next complete read. If interrupted
	// earlier, the empty registry fingerprint forces a check backfill on retry.
	if err := w.connectors.UpsertAssetHashEntries(ctx, c.ID, []connector.AssetHashEntry{{AssetID: a.ID, Hash: asset.ContentHash(a), AssetName: a.Name, AssetType: a.Type, Region: a.Region, PubIPUnread: true}}); err != nil {
		return fmt.Errorf("record group comparison: %w", err)
	}
	fp := splitSyncFingerprint(c.SyncFingerprint)
	fp.assetFP = "pending-rule-reconciliation"
	if err := w.connectors.UpdateSyncFingerprint(ctx, c.ID, combineSyncFingerprint(fp)); err != nil {
		return fmt.Errorf("record pending full comparison: %w", err)
	}
	enqueuePartialCorrelate(ids)
	return nil
}
