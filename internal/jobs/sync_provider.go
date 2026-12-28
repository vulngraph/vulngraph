// Package jobs — the lifecycle edge for provider-native findings.
//
// A provider-native feed computes its findings itself, so no check of ours can
// re-run and fall silent. Two kinds of evidence close one: the provider saying
// so (GHAS reports an alert fixed, dismissed or resolved —
// reconcileProviderClosures), or the provider no longer listing it, which counts
// only where the listing is proven complete (GuardDuty,
// collect.Result.MarkComplete — reconcileGuardDutyFindings), and only for the
// findings that listing could have returned. SCC's org-wide feed closes its own
// the second way in SCCWorker (scc.go).
package jobs

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// guardDutySource is the finding source the AWS collector records GuardDuty
// findings under.
const guardDutySource = "aws_guardduty"

// guardDutyThreatType is the type of a finding mapped from the GuardDuty
// listing itself. The collector also emits "coverage" findings under the same
// source (an EKS cluster GuardDuty names but inventory lacks); those are derived
// from the EKS listing as well, so a complete GuardDuty listing alone cannot
// prove one gone and they are never closed here.
const guardDutyThreatType = "threat"

// deliveredProviderScopes checks finding claims before their payloads are released.
// GuardDuty is regional; Defender's listing covers the whole subscription.
func deliveredProviderScopes(ctx context.Context, metrics *obs.Metrics, connectorID string, res *collect.Result) []collect.ScopeEnumeration {
	guardDuty := map[string]map[string]bool{}
	defender := map[string]bool{}
	for _, f := range res.Findings {
		if f.ID == "" || f.Type != guardDutyThreatType {
			continue
		}
		switch f.Source {
		case guardDutySource:
			if guardDuty[f.Region] == nil {
				guardDuty[f.Region] = map[string]bool{}
			}
			guardDuty[f.Region][f.ID] = true
		case defenderSource:
			defender[f.ID] = true
		}
	}
	var out []collect.ScopeEnumeration
	var mismatchedScopes []string
	var mismatchedSources []string
	for _, se := range res.CompletedEnumerations {
		scope, family, ok := strings.Cut(se.Scope, "/")
		if !ok || scope == "" {
			continue
		}
		var delivered int
		var src string
		switch family {
		case collect.GuardDutyFindingsFamily:
			if !slices.Contains(se.Types, collect.GuardDutyFindingType) {
				continue
			}
			delivered = len(guardDuty[scope])
			src = guardDutySource
		case collect.DefenderAlertsFamily:
			if !slices.Contains(se.Types, collect.DefenderAlertType) {
				continue
			}
			delivered = len(defender)
			src = defenderSource
		default:
			continue
		}
		if delivered < se.Count {
			log.FromContext(ctx).Warn().Str("connector_id", connectorID).Str("scope", se.Scope).
				Int("declared", se.Count).Int("delivered", delivered).
				Msg("sync: provider finding scope declared complete but its findings did not all reach the result; nothing is closed")
			metrics.ObserveProviderFindingDeliveryMismatch()
			res.Partial, res.BudgetOnly = true, false
			res.PartialReasons = append(res.PartialReasons, fmt.Sprintf("%s: delivered %d of %d provider findings", se.Scope, delivered, se.Count))
			res.ReadScopes = slices.DeleteFunc(res.ReadScopes, func(s string) bool { return s == scope || s == se.Scope })
			if !slices.Contains(res.UnreadScopes, scope) {
				res.UnreadScopes = append(res.UnreadScopes, scope)
			}
			mismatchedScopes = append(mismatchedScopes, se.Scope)
			if !slices.Contains(mismatchedSources, src) {
				mismatchedSources = append(mismatchedSources, src)
			}
			continue
		}
		out = append(out, se)
	}
	if len(mismatchedScopes) > 0 {
		res.CompletedEnumerations = slices.DeleteFunc(res.CompletedEnumerations, func(e collect.ScopeEnumeration) bool {
			return slices.Contains(mismatchedScopes, e.Scope)
		})
	}
	if len(mismatchedSources) > 0 {
		res.ClosedFindings = slices.DeleteFunc(res.ClosedFindings, func(c collect.FindingClosure) bool {
			return slices.Contains(mismatchedSources, c.Source)
		})
	}
	return out
}

// providerFindingReconciler is the slice of finding.Service the provider-native
// reconcile needs.
type providerFindingReconciler interface {
	OpenKeysByConnector(ctx context.Context, source, connectorID string) ([]finding.OpenKey, error)
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
	Resolve(ctx context.Context, findings []finding.Finding, reason finding.ResolutionReason) error
}

// stampFindingProvenance tags every provider-native finding with the listing
// that emitted it (a connector id, or a connector-less feed's scope such as
// SCC's) — the findings counterpart of stampProvenance. Findings carry no
// account or connector column, and the reconcile below may only judge a finding
// against the listing that produced it.
func stampFindingProvenance(findings []finding.Finding, connectorID string) {
	for i := range findings {
		if findings[i].Metadata == nil {
			findings[i].Metadata = map[string]string{}
		}
		findings[i].Metadata[finding.ProvenanceConnectorKey] = connectorID
	}
}

// completedGuardDutyRegions returns the regions whose GuardDuty listing this
// sweep proved complete.
func completedGuardDutyRegions(completed []collect.ScopeEnumeration) map[string]bool {
	out := map[string]bool{}
	for _, se := range completed {
		region, family, ok := strings.Cut(se.Scope, "/")
		if ok && region != "" && family == collect.GuardDutyFindingsFamily {
			out[region] = true
		}
	}
	return out
}

// reconcileGuardDutyFindings closes stored GuardDuty threat findings that a
// complete listing stopped returning — archived by an operator, matched by a
// suppression rule, or aged out of the listing window. Only open findings this
// connector last emitted, in a region whose listing was proven complete this
// sweep, and whose id this sweep did not emit in ANY region: the collector's id
// is per (resource, type) without the region, so one id can be live in a region
// other than the one its stored row names.
//
// Resolved as ReasonProviderClosed, never ReasonFixed: GuardDuty dropping a
// finding says nobody needs to look at it any more, not that the threat was
// remediated.
//
// Best-effort like every lifecycle edge: any read or write error resolves
// nothing this sweep and the next sweep retries.
func reconcileGuardDutyFindings(ctx context.Context, svc providerFindingReconciler, connectorID string, completed []collect.ScopeEnumeration, emittedIDs map[string]bool) {
	regions := completedGuardDutyRegions(completed)
	if len(regions) == 0 {
		return
	}
	closeUnlistedFindings(ctx, svc, unlistedFeed{
		name: "guardduty", source: guardDutySource, typ: guardDutyThreatType, provenance: connectorID,
		inScope: func(region string) bool { return regions[region] },
	}, emittedIDs)
}

// defenderSource is the finding source the Azure collector records Defender
// for Cloud alerts under; its listing findings are all of type threat.
const defenderSource = "azure_defender"

// reconcileDefenderAlerts closes stored Defender for Cloud threat findings that
// a complete subscription listing stopped returning (aged out of Defender's
// retention or deleted). A connector is one subscription, so a complete
// listing covers every finding this connector emitted. Dismissed and resolved
// alerts are closed with their own reason by reconcileProviderClosures.
func reconcileDefenderAlerts(ctx context.Context, svc providerFindingReconciler, connectorID string, completed []collect.ScopeEnumeration, emittedIDs map[string]bool) {
	listed := false
	for _, se := range completed {
		if _, family, ok := strings.Cut(se.Scope, "/"); ok && family == collect.DefenderAlertsFamily {
			listed = true
		}
	}
	if !listed {
		return
	}
	closeUnlistedFindings(ctx, svc, unlistedFeed{
		name: "defender", source: defenderSource, typ: guardDutyThreatType, provenance: connectorID,
		inScope: func(string) bool { return true },
	}, emittedIDs)
}

// unlistedFeed names one provider listing proven complete: the open findings
// of source and typ last emitted under provenance (finding.ProvenanceConnectorKey),
// in a region inScope accepts, are exactly what it could have returned.
type unlistedFeed struct {
	name       string // for logs
	source     string
	typ        string
	provenance string
	inScope    func(region string) bool
}

// closeUnlistedFindings resolves, as ReasonProviderClosed, every stored open
// finding of feed that its complete listing did not return (emittedIDs). The
// listing is matched by id alone: a provider id can be live in a region other
// than the one its stored row names. Any read or write error resolves nothing.
func closeUnlistedFindings(ctx context.Context, svc providerFindingReconciler, feed unlistedFeed, emittedIDs map[string]bool) {
	if feed.provenance == "" {
		return
	}
	logger := log.FromContext(ctx).With().Str("feed", feed.name).Str("provenance", feed.provenance).Logger()

	keys, err := svc.OpenKeysByConnector(ctx, feed.source, feed.provenance)
	if err != nil {
		logger.Warn().Err(err).Msg("provider reconcile read failed (nothing resolved)")
		return
	}
	var ids []string
	for _, k := range keys {
		if feed.inScope(k.Region) && k.Type == feed.typ && !emittedIDs[k.ID] {
			ids = append(ids, k.ID)
		}
	}

	var toResolve []finding.Finding
	for start := 0; start < len(ids); start += reconcileBatch {
		end := min(start+reconcileBatch, len(ids))
		stored, err := svc.ByIDs(ctx, ids[start:end])
		if err != nil {
			logger.Warn().Err(err).Msg("provider reconcile hydrate failed (nothing resolved)")
			return
		}
		// Re-checked on the hydrated row: a concurrent write between the key read
		// and this one (another sweep re-observing it) must win over a stale key.
		for _, f := range stored {
			if f.Source == feed.source && f.Type == feed.typ && !f.Resolved() &&
				feed.inScope(f.Region) && f.Metadata[finding.ProvenanceConnectorKey] == feed.provenance {
				toResolve = append(toResolve, f)
			}
		}
	}
	if len(toResolve) == 0 {
		return
	}
	if err := svc.Resolve(ctx, toResolve, finding.ReasonProviderClosed); err != nil {
		logger.Warn().Err(err).Int("findings", len(toResolve)).Msg("provider reconcile resolve failed")
		return
	}
	logger.Info().Int("findings", len(toResolve)).
		Msg("provider findings resolved (no longer listed as active by their provider)")
}

// reconcileProviderClosures resolves the stored findings a provider itself
// reported closed this sweep (collect.Result.ClosedFindings: a GHAS alert fixed,
// dismissed or resolved on GitHub), each with the reason the provider's state
// maps to and the provider's own words as resolved_reason. A closure is positive
// evidence about one alert, so unlike reconcileGuardDutyFindings it needs no
// completeness claim — but it closes only an open finding of the closure's
// source that this connector last emitted, and never one this sweep's open
// listing returned (the alert was reopened between the two listings).
//
// Best-effort like every lifecycle edge: a read or write error resolves nothing
// for that batch, and the next sweep reads the closure again (the collector
// re-reads closures inside its lookback window).
func reconcileProviderClosures(ctx context.Context, svc providerFindingReconciler, connectorID string, closures []collect.FindingClosure, emittedIDs map[string]bool) {
	if len(closures) == 0 || connectorID == "" {
		return
	}
	logger := log.FromContext(ctx)
	byID := make(map[string]collect.FindingClosure, len(closures))
	var ids []string
	for _, c := range closures {
		if c.ID == "" || !c.Reason.Valid() || emittedIDs[c.ID] {
			continue
		}
		if _, dup := byID[c.ID]; !dup {
			ids = append(ids, c.ID)
			byID[c.ID] = c
		}
	}

	toResolve := map[finding.ResolutionReason][]finding.Finding{}
	for start := 0; start < len(ids); start += reconcileBatch {
		end := min(start+reconcileBatch, len(ids))
		stored, err := svc.ByIDs(ctx, ids[start:end])
		if err != nil {
			logger.Warn().Err(err).Str("connector_id", connectorID).
				Msg("sync: provider closure hydrate failed (batch not resolved)")
			continue
		}
		for _, f := range stored {
			c := byID[f.ID]
			if f.Source != c.Source || f.Resolved() || f.Metadata[finding.ProvenanceConnectorKey] != connectorID {
				continue
			}
			if f.Metadata == nil {
				f.Metadata = map[string]string{}
			}
			f.Metadata["resolved_reason"] = c.Note
			f.Metadata["resolved_by"] = c.Source
			toResolve[c.Reason] = append(toResolve[c.Reason], f)
		}
	}
	for reason, fs := range toResolve {
		if err := svc.Resolve(ctx, fs, reason); err != nil {
			logger.Warn().Err(err).Str("connector_id", connectorID).Str("reason", string(reason)).
				Int("findings", len(fs)).Msg("sync: provider closure resolve failed")
			continue
		}
		logger.Info().Str("connector_id", connectorID).Str("reason", string(reason)).Int("findings", len(fs)).
			Msg("sync: findings resolved (closed by their provider)")
	}
}
