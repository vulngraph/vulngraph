package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// syncChecksFingerprint is the fingerprint whose change forces a full-asset
// backfill: the check registry's, plus the CIEM logic version, whose rules
// live outside the registry.
func syncChecksFingerprint(registry, ciemVersion string) string {
	sum := sha256.Sum256([]byte(registry + "\x00ciem:" + ciemVersion))
	return hex.EncodeToString(sum[:8])
}

// backfillChecksFingerprint is the fingerprint this worker compares against a
// connector's stored one to decide on a full-asset check backfill.
func (w *SyncWorker) backfillChecksFingerprint() string {
	return syncChecksFingerprint(w.checks.Fingerprint(), ciem.LogicVersion)
}

// assetReader loads stored organization-policy evidence for the sweep.
type assetReader interface {
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
}

// accountSyncReader names the connector that reads each AWS account, and
// that connector's latest sync (*connector.Service).
type accountSyncReader interface {
	AWSConnectorAccounts(ctx context.Context) (map[string]string, error)
	Get(ctx context.Context, id string) (connector.Connector, error)
}

// syncHealthy reports, for the accounts of stored, whether the enabled
// connector that reads each completed its latest sync. Without owners, or when
// they cannot be read, it trusts no account: a stored trust policy then
// refutes nothing, and its path stays unknown.
func syncHealthy(ctx context.Context, owners accountSyncReader, stored []asset.Asset) func(string) bool {
	if owners == nil {
		return nil
	}
	accounts, err := owners.AWSConnectorAccounts(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("ciem: connector accounts unread; stored trust policies refute nothing this sweep")
		return nil
	}
	healthy := map[string]bool{}
	for _, a := range stored {
		id, ok := accounts[a.AccountID]
		if !ok || healthy[a.AccountID] {
			continue
		}
		c, err := owners.Get(ctx, id)
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("account_id", a.AccountID).Msg("ciem: connector unread; its stored trust policies refute nothing this sweep")
			continue
		}
		healthy[a.AccountID] = c.Enabled && c.SyncStatus == connector.SyncOK
	}
	return func(account string) bool { return healthy[account] }
}

// analyzeIAM runs the CIEM engine over a sweep and stamps each identity's
// privilege tier, and each AWS role's and user's admin signal, onto assets in
// place. It runs BEFORE the fingerprint, diff and
// ingest so the tier is part of the persisted asset and of its content hash: a
// tier change re-checks the principal, and the posture checks — which only see
// collector output — can read it.
//
// The returned input is what the engine saw (the sweep plus the accounts' SCP
// sets), which the escalation-edge writer resolves edge endpoints against.
// unread is set when the organization-evidence read failed, and says so for the
// connector's note. Candidates remain visible, but the coverage and tier are
// unknown and cannot resolve findings.
func analyzeIAM(ctx context.Context, store assetReader, owners accountSyncReader, assets []asset.Asset) ([]asset.Asset, ciem.AnalysisResult, string, error) {
	// SCPs are collected only by the management connector, so a member
	// account's own sweep doesn't carry them. Fetch the aws_scp_set asset for
	// each account present in this sweep and hand them to CIEM so it can cap
	// effective permissions. A missing SCP asset leaves applicability unknown.
	input := assets
	scps, remote, err := fetchSCPAssets(ctx, store, assets)
	partial := err != nil
	var unread string
	if partial {
		// The store's error text (query, host) goes to the log, not the note
		// the UI and MCP show.
		unread = fmt.Sprintf("the service control policies of %d accounts could not be read from the inventory store, so their privilege tiers and organization coverage are unknown this sweep", len(remote))
		log.FromContext(ctx).Warn().Err(err).Int("accounts", len(remote)).
			Msg("ciem: scp asset fetch failed — organization coverage unknown; retaining permission candidates")
	} else if len(scps) > 0 {
		input = append(append([]asset.Asset(nil), assets...), scps...)
	}
	// The analysis runs in the sync's write window, so it stops when the window
	// does: a sync that outlives its window could outlive its job's hard stop.
	result, err := ciem.AnalyzeIAMAssetsWithin(ctx, input, ciem.ExternalReads{})
	if err != nil {
		return nil, ciem.AnalysisResult{}, "", fmt.Errorf("analyzeIAM: %w", err)
	}
	// An assume-chain path into another account's role is decided against
	// what that account's connector already read: its trust policy refutes
	// when read within ciem.ExternalTrustMaxAge by a connector whose latest
	// sync completed (a second analysis with those rows, only when one was
	// read), its grade proves. A failed read leaves those verdicts unknown.
	if ids := result.ExternalTargetIDs(); len(ids) > 0 {
		if stored, err := store.ByIDs(ctx, ids); err != nil {
			log.FromContext(ctx).Warn().Err(err).Int("principals", len(ids)).
				Msg("ciem: assume-chain targets outside this connector could not be read; their escalation verdicts stay unknown")
			result.ExternalTargetsUnread()
		} else {
			if ciem.TrustPolicyRead(stored) {
				result, err = ciem.AnalyzeIAMAssetsWithin(ctx, input, ciem.ExternalReads{
					Principals: stored, SyncHealthy: syncHealthy(ctx, owners, stored), Now: time.Now()})
				if err != nil {
					return nil, ciem.AnalysisResult{}, "", fmt.Errorf("analyzeIAM: with other connectors' reads: %w", err)
				}
			}
			result.ResolveExternalTargets(stored)
		}
	}
	// Scores belong to this observation, just like the tier. Apply them before
	// the one inventory write: re-inserting ScoredAssets afterward would put
	// its older observation fields and last_seen over a concurrent newer sync.
	scores := make(map[string]uint8, len(result.ScoredAssets))
	for _, a := range result.ScoredAssets {
		scores[a.ID] = a.RiskScore
	}
	for i := range assets {
		if score, ok := scores[assets[i].ID]; ok {
			assets[i].RiskScore = score
		}
	}
	ciem.StampAWSOrganizationCoverage(assets, result.OrganizationPolicyCoverage)
	ciem.StampTiers(assets, result.Tiers)
	ciem.StampAdmin(assets, result.Admin)
	return input, result, unread, nil
}

// ciemFindings maps CIEM engine privesc findings onto finding.Finding. Only
// principals in `targets` are included (matching the CSPM changed-asset cadence
// so unchanged assets keep their enriched scores). Source/Type/CheckID are the
// values PrivescCount, ToxicCombo, and enrich bucketing key on — the engine is
// the single source of these findings.
func ciemFindings(fs []ciem.PrivescFinding, targets map[string]bool, now time.Time) []finding.Finding {
	out := make([]finding.Finding, 0, len(fs))
	for _, f := range fs {
		if targets != nil && !targets[f.PrincipalID] {
			continue
		}
		meta := map[string]string{finding.EscalationKey: f.Escalation}
		if f.EscalationDetail != "" {
			meta[finding.EscalationDetailKey] = f.EscalationDetail
		}
		if len(f.GrantedBy) > 0 {
			meta[finding.GrantedByKey] = strings.Join(f.GrantedBy, "; ")
		}
		if f.TargetUnread {
			meta[finding.EscalationTargetUnreadKey] = "true"
		}
		out = append(out, finding.Finding{
			ID:           dbutil.DeterministicID(f.RuleID, f.PrincipalID),
			Source:       "cspm",
			Type:         "ciem_privesc",
			Severity:     finding.Severity(f.Severity),
			Title:        ciem.PrivescTitle(f.Technique),
			Description:  f.Description,
			ResourceType: f.PrincipalType,
			ResourceID:   f.PrincipalID,
			ResourceName: f.PrincipalName,
			CheckID:      f.RuleID,
			Remediation:  ciem.PrivescRemediation(f.Technique),
			DetectedAt:   now,
			Metadata:     meta,
		})
	}
	return out
}

// fetchSCPAssets loads the aws_scp_set asset for every distinct AWS account
// in the sweep that does not carry its own (the management connector's sweep
// does). remote is the set of accounts read from the store — on an error,
// the accounts whose SCP coverage is unknown. An absent asset remains absent;
// the shared evaluator recognizes that as unknown, never as an exemption.
func fetchSCPAssets(ctx context.Context, store assetReader, assets []asset.Asset) (scps []asset.Asset, remote map[string]bool, err error) {
	inSweep := map[string]bool{}
	for _, a := range assets {
		if a.Type == "aws_scp_set" {
			inSweep[a.AccountID] = true
		}
	}
	remote = map[string]bool{}
	var ids []string
	for _, a := range assets {
		if a.Provider != asset.ProviderAWS || a.AccountID == "" || inSweep[a.AccountID] || remote[a.AccountID] {
			continue
		}
		remote[a.AccountID] = true
		ids = append(ids, "aws_scp:"+a.AccountID)
	}
	if len(ids) == 0 {
		return nil, remote, nil
	}
	scps, err = store.ByIDs(ctx, ids)
	if err != nil {
		return nil, remote, fmt.Errorf("fetchSCPAssets: %w", err)
	}
	return scps, remote, nil
}

// escalationEdgeStore writes the CIEM escalation edges and retires the stale
// ones. *asset.Service satisfies it.
type escalationEdgeStore interface {
	edgeSetStore
	IngestEdges(ctx context.Context, edges []asset.Edge) error
}

// writeEscalationEdges writes the can_escalate_to edges of the analysis's
// paths, then retires the stored ones it no longer builds out of the
// principals it evaluated in full (ciem.AnalysisResult.EdgeSources).
//
// Sync never deletes an edge, only re-stamps the live ones, so an edge whose
// path was refuted (its target's trust now admits only another principal)
// stayed traversable for the whole edge freshness window: Cypher, blast and
// attack paths still walked an escalation the analysis had dropped. Only a
// complete sweep retires (complete false: an SCP set or a scope unread, or a
// region excluded as unreachable), only after the write succeeded, only
// versions older than before, this sweep's start, and never an edge of a rule
// whose targets come off the sweep's EC2 instances
// (ciem.InstanceTargetedRule): an instance profile that did not resolve
// drops a true target without refuting it.
func writeEscalationEdges(ctx context.Context, store escalationEdgeStore, connectorID string, input []asset.Asset, result ciem.AnalysisResult, complete bool, before time.Time) {
	logger := log.FromContext(ctx)
	edges, dangling := ciem.EscalationEdges(input, result.Paths)
	if dangling > 0 {
		logger.Debug().Int("dangling", dangling).Msg("ciem: escalation targets outside this sweep's asset set, not written")
	}
	if len(edges) > 0 {
		if err := store.IngestEdges(ciemLoadSet(ctx, connectorID), edges); err != nil {
			logger.Warn().Err(err).Int("edges", len(edges)).Msg("ciem: escalation edge ingest failed")
			return
		}
		logger.Debug().Int("edges", len(edges)).Msg("ciem: escalation edges written")
	}
	if n, err := retireRefusedEscalations(ctx, store, edges, result, before); err != nil {
		logger.Warn().Err(err).Str("connector_id", connectorID).Msg("ciem: escalation edges into refusing roles not retired; the next sweep retries")
	} else if n > 0 {
		logger.Info().Str("connector_id", connectorID).Int("edges", n).Msg("ciem: retired escalation edges into roles whose trust refuses the holder")
	}
	if !complete || len(result.EdgeSources) == 0 {
		return
	}
	res := collect.Result{Edges: edges}
	for _, id := range result.EdgeSources {
		res.CompleteEdgeSets = append(res.CompleteEdgeSets, collect.EdgeSet{SrcID: id, EdgeType: ciem.EscalationEdgeType})
	}
	n, err := retireSupersededEdges(ctx, keepInstanceTargeted{store}, res, before)
	if err != nil {
		logger.Warn().Err(err).Str("connector_id", connectorID).Msg("ciem: stale escalation edges not retired; the next sweep retries")
		return
	}
	if n > 0 {
		logger.Info().Str("connector_id", connectorID).Int("edges", n).Msg("ciem: retired escalation edges the analysis no longer derives")
	}
}

// retireRefusedEscalations retires the stored can_escalate_to edges from a
// holder into a target whose read trust policy refuses it
// (ciem.AnalysisResult.Refused), unless this sweep built the edge again
// through a path that needs no trust. The refusal is what was read, so it
// holds on any sweep, a partial one included: writeEscalationEdges' full
// retirement waits for a complete one, and a large account is partial on
// most sweeps, which left such an edge traversable for good. Only versions
// older than before are removed. Only a holder whose own permissions were
// read in full (EdgeSources) and only an edge stored under a rule that needs
// the target's trust (ciem.TrustGatedRule) are retired: an unread group
// policy's iam:UpdateAssumeRolePolicy grant needs no trust, so its edge is
// real whatever the trust policy says. An instance-targeted rule's edge is
// never retired.
func retireRefusedEscalations(ctx context.Context, store edgeSetStore, built []asset.Edge, result ciem.AnalysisResult, before time.Time) (int, error) {
	observed := make(map[string]bool, len(result.EdgeSources))
	for _, src := range result.EdgeSources {
		observed[src] = true
	}
	rebuilt := make(map[ciem.EscalationPair]bool, len(built))
	for _, e := range built {
		rebuilt[ciem.EscalationPair{Source: e.SrcID, Target: e.DstID}] = true
	}
	stale := map[ciem.EscalationPair]bool{}
	var srcs []string
	for _, p := range result.Refused {
		if rebuilt[p] || stale[p] || !observed[p.Source] {
			continue
		}
		if !slices.ContainsFunc(srcs, func(s string) bool { return s == p.Source }) {
			srcs = append(srcs, p.Source)
		}
		stale[p] = true
	}
	var retire []asset.Edge
	for start := 0; start < len(srcs); start += imageEdgeBatch {
		stored, err := keepInstanceTargeted{store}.EdgesOutBatch(ctx, srcs[start:min(start+imageEdgeBatch, len(srcs))], ciem.EscalationEdgeType)
		if err != nil {
			return 0, fmt.Errorf("retireRefusedEscalations: %w", err)
		}
		for _, e := range stored {
			if stale[ciem.EscalationPair{Source: e.SrcID, Target: e.DstID}] && ciem.TrustGatedRule(e.Properties["rule"]) {
				retire = append(retire, e)
			}
		}
	}
	if len(retire) == 0 {
		return 0, nil
	}
	if err := store.RetireSupersededEdges(ctx, retire, before); err != nil {
		return 0, fmt.Errorf("retireRefusedEscalations: %w", err)
	}
	return len(retire), nil
}

// ciemRecordTargets is the principals whose CIEM findings this sweep records,
// nil for every principal (the checks ran on every asset), and of them the
// ones recorded only because a target their paths reach changed
// (ciem.AnalysisResult.SourcesReaching): a role whose trust policy now
// refuses the holder changes the holder's verdict though the holder did not
// change, and without this its finding kept the old one.
func ciemRecordTargets(all, checkTargets []asset.Asset, result ciem.AnalysisResult) (map[string]bool, []asset.Asset) {
	if len(checkTargets) == len(all) {
		return nil, nil
	}
	targets := make(map[string]bool, len(checkTargets))
	for _, a := range checkTargets {
		targets[a.ID] = true
	}
	extra := map[string]bool{}
	for _, id := range result.SourcesReaching(targets) {
		if !targets[id] {
			extra[id] = true
		}
	}
	var retargeted []asset.Asset
	for _, a := range all {
		if extra[a.ID] {
			targets[a.ID] = true
			retargeted = append(retargeted, a)
		}
	}
	return targets, retargeted
}

// reconcileCIEMFindings closes the CIEM findings the CSPM reconcile does not
// reach. The retargeted principals (ciemRecordTargets) are reconciled for
// their CIEM findings alone: the checks did not run on them, so only CIEM's
// silence is read. And on a partial sweep, which withholds a CIEM finding's
// resolution because the producer cannot vouch for what the failed family
// held, a finding whose path every target's read trust policy refuses
// (ciem.AnalysisResult.RefusedByTrust) still closes: that verdict rests on
// what was read. recordedFor is the principals whose findings were recorded
// this sweep (nil: all of them); no other principal's silence means anything.
func reconcileCIEMFindings(ctx context.Context, svc findingLifecycler, registry *checks.Registry, all []asset.Asset,
	recordedFor map[string]bool, retargeted []asset.Asset, result ciem.AnalysisResult, emitted map[string]bool, partial bool) {
	if len(retargeted) > 0 {
		reconcileResolvedFindings(ctx, ciemOnly{findingLifecycler: svc}, registry, retargeted, emitted, partial)
	}
	if !partial || len(result.RefusedByTrust) == 0 {
		return
	}
	// RefusedByTrust names only holders whose own permissions were read in
	// full (ciem's noteReach): an unread group or inline policy may hold the
	// grant that keeps the path.
	refuted := map[string]bool{}
	sources := map[string]bool{}
	for _, p := range result.RefusedByTrust {
		if recordedFor == nil || recordedFor[p.Source] {
			refuted[dbutil.DeterministicID(p.Target, p.Source)] = true
			sources[p.Source] = true
		}
	}
	var principals []asset.Asset
	for _, a := range all {
		if sources[a.ID] {
			principals = append(principals, a)
		}
	}
	reconcileResolvedFindings(ctx, ciemOnly{findingLifecycler: svc, only: refuted}, registry, principals, emitted, false)
}

// ciemOnly narrows the reconcile's stored-finding read to CIEM privesc
// findings, and to the ids in only when it is set.
type ciemOnly struct {
	findingLifecycler
	only map[string]bool
}

func (c ciemOnly) keep(f finding.Finding) bool {
	return f.Type == "ciem_privesc" && (c.only == nil || c.only[f.ID])
}

func (c ciemOnly) ByResourceIDs(ctx context.Context, ids []string) ([]finding.Finding, error) {
	stored, err := c.findingLifecycler.ByResourceIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ciemOnly: %w", err)
	}
	return slices.DeleteFunc(stored, func(f finding.Finding) bool { return !c.keep(f) }), nil
}

func (c ciemOnly) ResolutionCandidatesByResourceIDs(ctx context.Context, ids []string) ([]finding.ResolutionCandidate, error) {
	rows, err := resolutionCandidates(ctx, c.findingLifecycler, ids)
	if err != nil {
		return nil, fmt.Errorf("ciemOnly: %w", err)
	}
	var out []finding.ResolutionCandidate
	for _, f := range rows {
		if c.keep(f) {
			out = append(out, finding.ResolutionCandidate{ID: f.ID, Source: f.Source, Type: f.Type,
				ResourceID: f.ResourceID, CheckID: f.CheckID, ResolvedAt: f.ResolvedAt})
		}
	}
	return out, nil
}

// escalationSetComplete reports a sweep whose CIEM analysis saw every
// principal and instance of its scope: not partial, and no region excluded as
// unreachable. A gap-only sweep reconciles assets like a complete one
// (observeCoverageGap), but an instance in an excluded region is not in its
// input, so an escalation into its role would read as refuted.
func escalationSetComplete(partial bool, gap coverageGap) bool {
	return !partial && len(gap.regions) == 0
}

// keepInstanceTargeted is an edge-set store whose reads leave out the
// escalation edges of instance-targeted rules (ciem.InstanceTargetedRule), so
// retirement never removes one.
//
// It judges an edge by the rule it was stored with, and EscalationEdges keeps
// one edge per (source, target) pair: the first path's rule. A pair that both
// a non-SSM path and an SSM path reached is stored under the non-SSM rule, so
// if only the non-SSM path is refuted and the SSM path's target drops out of
// a sweep (its instance unresolved), that edge can still be retired.
type keepInstanceTargeted struct{ edgeSetStore }

func (k keepInstanceTargeted) EdgesOutBatch(ctx context.Context, srcIDs []string, edgeType string) ([]asset.Edge, error) {
	edges, err := k.edgeSetStore.EdgesOutBatch(ctx, srcIDs, edgeType)
	if err != nil {
		return nil, fmt.Errorf("keepInstanceTargeted: %w", err)
	}
	return slices.DeleteFunc(edges, func(e asset.Edge) bool { return ciem.InstanceTargetedRule(e.Properties["rule"]) }), nil
}
