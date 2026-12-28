package ciem

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// AnalysisResult is the output of AnalyzeIAMAssets.
// ScoredAssets are the input IAM assets with RiskScore bumped based on worst
// detected privesc severity. The caller folds their scores into the current observation before its single
// inventory write and fingerprint. When the in-memory graph is rebuilt, BFS then
// propagates the elevated risk outward to adjacent EC2/Lambda/etc. nodes.
type AnalysisResult struct {
	ScoredAssets               []asset.Asset
	OrganizationPolicyCoverage map[string]bool
	Paths                      []PrivescResult
	// EdgeSources are the IAM principals whose own permissions this analysis
	// read and evaluated in full: Paths hold every escalation each of them
	// has, so a stored can_escalate_to edge out of one that EscalationEdges
	// no longer builds (a target whose trust now refuses it) is stale. A
	// principal that could not be evaluated, or whose own policies were not
	// all read, is not among them: its missing path is unknown, not absent.
	EdgeSources []string
	// Findings is one privesc finding per detected path, ready for the sync job
	// to persist as ciem_privesc findings. This is the single source of privesc
	// findings, with severity scaled by inbound assumability at the source.
	Findings []PrivescFinding
	// Tiers is the privilege tier of every IAM asset in the input, keyed by
	// asset id; StampTiers writes them onto the assets.
	Tiers map[string]TierVerdict
	// Admin is the admin signal of every AWS IAM role and user in the input,
	// keyed by asset id; StampAdmin writes them onto the assets.
	Admin map[string]AdminVerdict
	// Refused are the holder and target pairs of assume-chain paths whose
	// target's read trust policy refuses the holder (noteReach): no
	// can_escalate_to edge stands between them, whatever else the sweep read.
	Refused []EscalationPair
	// RefusedByTrust are the findings (rule on a principal) whose assume-chain
	// path every target's read trust policy refuses, with no grant left
	// unresolved: refuted by what was read, not by what was missing.
	RefusedByTrust []EscalationPair

	// reaches maps each principal to every principal its detected paths name
	// as a target, refuted or not (SourcesReaching).
	reaches map[string][]string

	// pending are the assume-chain findings, kept so ResolveExternalTargets
	// can re-decide the unknown ones against other connectors' principals.
	pending []pendingProof
	proof   *proofIndex
	// scoring holds each scored principal's row before the bump and its
	// paths, so rescoreUnproven can score it again once verdicts change.
	scoring map[string]scoringInput
}

// PrivescFinding is the engine's finding-shaped output for one detected path.
// The sync job maps it onto finding.Finding (kept here so the ciem package stays
// free of the finding domain import).
type PrivescFinding struct {
	PrincipalID   string // resource id (ARN / SA / principal)
	PrincipalType string // iam_role | iam_user | gcp_service_account | azure_*
	PrincipalName string
	RuleID        string // e.g. "aws-privesc-15" — becomes CheckID
	Technique     string
	Description   string
	Severity      string // rule severity, capped by inbound assumability
	Steps         []string
	Resources     []string
	// Escalation is EscalationProven or EscalationUnknown. A path whose grant
	// holds only under a Condition is unknown and at most medium. Otherwise
	// every technique but an assume-chain one (assumeChainRules) is proven by
	// construction. An assume-chain path is proven when a principal it reaches
	// is known to be more privileged than the holder (and, for sts:AssumeRole,
	// its trust admits the holder), and unknown otherwise.
	Escalation       string
	EscalationDetail string // why the verdict is unknown or assume-chain proven; "" otherwise
	// GrantedBy names the policy statements that grant the path
	// (PrivescResult.GrantedBy), so one shared policy groups as one grant.
	GrantedBy []string
	// TargetUnread: the escalation is unknown because the read of its
	// targets in other accounts failed (ExternalTargetsUnread), not because
	// targets that were read fell short.
	TargetUnread bool
}

// AnalyzeIAMAssets runs CIEM privilege escalation detection across all IAM
// assets in the provided slice. Non-IAM assets are silently skipped.
// Returns a copy of each affected IAM asset with RiskScore bumped, plus the
// raw detected paths. The caller folds these scores into the observation before writing it; BFS then propagates
// the risk outward to adjacent nodes.
func AnalyzeIAMAssets(ctx context.Context, assets []asset.Asset) AnalysisResult {
	return AnalyzeIAMAssetsWith(ctx, assets, ExternalReads{})
}

// AnalyzeIAMAssetsWith is AnalyzeIAMAssets with external: principals outside
// the sweep that their own connector already read (the stored rows of
// ExternalTargetIDs). Only their trust policies are weighed here, and only a
// read within ExternalTrustMaxAge by a connector whose latest sync completed:
// such an sts:AssumeRole path into another account's role that refuses the
// holder is refuted as one in the sweep is, and an older or unhealthy read
// stays unknown with the reason. Proving into them is ResolveExternalTargets.
//
// It runs to the end whatever happens to ctx (it reads only its logger); a
// caller on a deadline uses AnalyzeIAMAssetsWithin.
func AnalyzeIAMAssetsWith(ctx context.Context, assets []asset.Asset, external ExternalReads) AnalysisResult {
	result, _ := AnalyzeIAMAssetsWithin(context.WithoutCancel(ctx), assets, external)
	return result
}

// AnalyzeIAMAssetsWithin is AnalyzeIAMAssetsWith that stops between principals
// once ctx ends, and then returns an error and no result: a sweep cut part-way
// has not graded the principals it did not reach, and an empty analysis would
// read as "no escalation".
func AnalyzeIAMAssetsWithin(ctx context.Context, assets []asset.Asset, external ExternalReads) (AnalysisResult, error) {
	logger := log.FromContext(ctx)
	result := AnalysisResult{scoring: map[string]scoringInput{}, reaches: map[string][]string{}}

	// Applicability is principal-specific: SCPs do not constrain management
	// accounts or service-linked roles, and missing inventory is unknown.
	contexts := scpPoliciesByAccount(assets)
	organizationPolicies := map[string][]Policy{}
	result.OrganizationPolicyCoverage = map[string]bool{}
	for _, a := range assets {
		if a.Provider == asset.ProviderAWS && isIAMAsset(a.Type) {
			policies, complete := AWSOrganizationPolicies(a, contexts[a.AccountID])
			organizationPolicies[a.ID] = policies
			result.OrganizationPolicyCoverage[a.ID] = complete
		}
	}
	assets = append([]asset.Asset(nil), assets...)
	StampAWSOrganizationCoverage(assets, result.OrganizationPolicyCoverage)

	// First pass: how privileged is each principal already, and what is the most
	// privileged thing in its scope? A technique that reaches nothing above what
	// the principal holds is not an escalation (see privilege_delta.go). Computed
	// up front because it needs every principal in the account/project, not just
	// the one being evaluated.
	tierByAsset := make(map[string]privilegeTier, len(assets))
	// unevaluable holds principals whose collected policies are present but
	// could not be parsed or evaluated: their tier is unknown for that reason,
	// not because nothing was collected.
	unevaluable := map[string]bool{}
	adminEscalationProven := map[string]bool{}
	scopeMax := map[string]privilegeTier{}
	permsByAsset := map[string][]EffectivePermission{}
	// aws-privesc-19/-28's scope names an EC2 instance, not a principal, so
	// resolveTargetPrincipals can never resolve it; see resolveSSMInstanceTargets.
	ec2Roles := ec2InstanceRoleByID(assets)
	result.Admin = map[string]AdminVerdict{}
	for _, a := range assets {
		if !isIAMAsset(a.Type) {
			continue
		}
		if err := analysisStopped(ctx); err != nil {
			return AnalysisResult{}, err
		}
		if asset.AdminSignalApplies(a) {
			result.Admin[a.ID] = AdminVerdict{} // unknown until the evaluation below decides it
		}
		p, err := principalFromAsset(a)
		if err != nil {
			unevaluable[a.ID] = true
			continue // no tier entry, so classifyTiers stamps unknown
		}
		if a.Provider == asset.ProviderAWS {
			p.Policies = append(p.Policies, organizationPolicies[a.ID]...)
		}
		perms, err := effectivePermissions(p)
		if err != nil {
			unevaluable[a.ID] = true
			continue // the main pass logs and skips this asset too
		}
		if asset.AdminSignalApplies(a) {
			result.Admin[a.ID] = awsAdminVerdict(a, p, result.OrganizationPolicyCoverage[a.ID])
		}
		tier := principalTier(string(a.Provider), a.Metadata["roles"], perms, a.AccountID)
		if a.Provider == asset.ProviderAWS {
			// Graded by the one definition of admin (awsPolicyTier), with the
			// Condition-gated Denies weighed rather than approximating every
			// Allow: a conditional guardrail that covers no privilege-relevant
			// action (a region lock) neither makes the principal short of admin
			// nor leaves its escalation unproven.
			var conditional []actionResource
			exact, err := evaluatePermissions(p, &conditional)
			if err != nil {
				unevaluable[a.ID] = true
				continue
			}
			tier = awsTierOf(exact, conditional)
			if !awsOwnPermissionsObserved(a) {
				tier = tierNormal // an unread policy may hold the Deny that makes it less
			}
			// A Condition-gated Deny that bears on admin (an MFA-gated Deny of
			// iam:*) may stop the escalation; one that covers no
			// privilege-relevant action (a region lock) does not.
			adminEscalationProven[a.ID] = awsGuardrailsPermitAdmin(p.Policies) && !denyBearsOnAdmin(conditional)
			for _, permission := range exact {
				if permission.Approximate {
					adminEscalationProven[a.ID] = false
				}
			}
		}
		tierByAsset[a.ID] = tier
		permsByAsset[a.ID] = perms
		if permissionDataObserved(a) && (a.Provider != asset.ProviderAWS || awsOwnPermissionsObserved(a)) {
			result.EdgeSources = append(result.EdgeSources, a.ID)
		}
		if tier > scopeMax[a.AccountID] {
			scopeMax[a.AccountID] = tier
		}
	}
	result.proof = newProofIndex(assets, tierByAsset, permsByAsset)
	for _, a := range external.Principals {
		if _, inSweep := result.proof.byID[a.ID]; inSweep || !isIAMAsset(a.Type) || a.Metadata["trust_policy"] == "" {
			continue
		}
		if why := external.refutationGap(a); why != "" {
			result.proof.externalStale[a.ID] = why
			continue
		}
		result.proof.external[a.ID] = a
	}

	// Detect every principal's paths first: whether an assume-chain path is
	// refuted depends on whether its targets can escalate on their own.
	detected, err := detectAll(ctx, assets, organizationPolicies, ec2Roles)
	if err != nil {
		return AnalysisResult{}, err
	}
	pathsByAsset := map[string][]PrivescResult{}
	edgeSource := make(map[string]bool, len(result.EdgeSources))
	for _, id := range result.EdgeSources {
		edgeSource[id] = true
	}
	for _, d := range detected {
		result.proof.escalates[d.asset.ID] = true
		result.proof.identityAdmin[d.asset.ID] = d.identityAdmin
	}
	for _, d := range detected {
		if err := analysisStopped(ctx); err != nil {
			return AnalysisResult{}, err
		}
		result.noteReach(d, edgeSource[d.asset.ID])
		a, perms, paths := d.asset, d.perms, refuteAssumeChains(d, result.proof)
		if len(paths) == 0 {
			continue
		}
		pathsByAsset[a.ID] = paths
		result.Paths = append(result.Paths, paths...)
		if d.identityAdmin {
			// Graded and scored below. Only an assume chain that leaves its
			// account is reported (refuteAssumeChains already dropped the rest).
			paths = slices.DeleteFunc(slices.Clone(paths), func(p PrivescResult) bool { return assumeChainRules[p.Rule.ID] == "" })
		}

		// One finding per detected path, severity capped twice, taking whichever
		// ceiling is lower: by who can actually assume the principal
		// (federated/MFA → medium; specific-principal → high), and by the
		// privilege delta — a technique that reaches nothing above what the principal
		// already holds is not an escalation.
		tier, sMax := tierByAsset[a.ID], scopeMax[a.AccountID]
		for _, p := range paths {
			pathTier, pathMax := tier, sMax
			if a.Provider == asset.ProviderAzure && !azureTierCoversScopes(tier, perms, p.Resources) {
				pathTier, pathMax = tierNormal, tierNormal
			}
			sev := capToPrivilegeDelta(capSeverity(p.Rule.Severity, a), pathTier, pathMax)
			escalation, detail := EscalationProven, ""
			if why, reuse := roleReuseRules[p.Rule.ID]; reuse {
				escalation, detail = EscalationUnknown, why
			}
			if why := roleIdentityTargetUnproven(p.Rule.ID, a.Type, perms); why != "" {
				escalation, detail = EscalationUnknown, why
			}
			if len(p.ConditionGated) > 0 {
				// A grant that holds only under an unevaluated Condition proves
				// nothing: graded unknown, and no higher than medium.
				escalation, detail = EscalationUnknown, conditionGatedEscalation(p.ConditionGated)
				if severityRank(sev) > severityRank(SeverityMedium) {
					sev = SeverityMedium
				}
			}
			if assumeChainRules[p.Rule.ID] != "" {
				pp := result.proof.pending(len(result.Findings), p.Rule.ID, a, tier, perms)
				pp.gated = p.ConditionGated
				result.pending = append(result.pending, pp)
			}
			result.Findings = append(result.Findings, PrivescFinding{
				PrincipalID:      a.ID,
				PrincipalType:    a.Type,
				PrincipalName:    a.Name,
				RuleID:           p.Rule.ID,
				Technique:        p.Rule.Technique,
				Description:      p.Rule.Description,
				Severity:         sev,
				Steps:            p.Steps,
				Resources:        p.Resources,
				Escalation:       escalation,
				EscalationDetail: detail,
				GrantedBy:        p.GrantedBy,
			})
		}

		// Bump the asset's risk score based on worst detected privesc severity.
		// BFS picks up the elevated score on the next graph rebuild and propagates
		// it outward to adjacent assets (EC2s executing as this role, etc.).
		bumped := a
		bumped.RiskScore = privescScore(pathsByAsset[a.ID], a, nil)
		result.ScoredAssets = append(result.ScoredAssets, bumped)
		result.scoring[a.ID] = scoringInput{base: a, paths: pathsByAsset[a.ID]}

		logger.Debug().Str("asset_id", a.ID).Int("paths", len(pathsByAsset[a.ID])).Int("findings", len(paths)).
			Str("trust_entry", a.Metadata["trust_entry"]).
			Uint8("score_before_verdicts", bumped.RiskScore).Msg("ciem: privilege escalation paths detected")
	}

	for _, pp := range result.pending {
		f := &result.Findings[pp.finding]
		f.Escalation, f.EscalationDetail = pp.verdict(result.proof, nil)
	}
	result.rescoreUnproven()

	result.Tiers = classifyTiers(assets, tierByAsset, pathsByAsset, adminEscalationProven, unevaluable)
	// The analysis result carries the same tier interpretation as its scores.
	StampTiers(result.ScoredAssets, result.Tiers)
	StampAdmin(result.ScoredAssets, result.Admin)
	return result, analysisStopped(ctx)
}

// analysisStopped is the error of an analysis whose ctx ended, naming the
// cause (a sync's write window, say) when it has one; nil while ctx is live.
func analysisStopped(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	if cause := context.Cause(ctx); cause != err {
		return fmt.Errorf("CIEM analysis stopped: %w: %w", err, cause)
	}
	return fmt.Errorf("CIEM analysis stopped: %w", err)
}

// detectedPaths is one principal's detected paths and the permissions they
// were detected from.
type detectedPaths struct {
	asset asset.Asset
	perms []EffectivePermission
	paths []PrivescResult
	// identityAdmin: the principal's own identity policies already grant
	// every action on every resource (see identityAdmin). Its paths still
	// grade its tier and score its node, but no technique inside its account
	// raises a finding, whatever its tier reads: escalating to authority it
	// already holds is moot, an SCP binds every principal of its account
	// alike so no technique lifts it past one, and SCPs never bind the
	// management account. An assume chain into another account, or into
	// accounts nobody listed, is not moot and is still reported.
	identityAdmin bool
}

// detectAll runs path detection over every IAM principal.
func detectAll(ctx context.Context, assets []asset.Asset, organizationPolicies map[string][]Policy, ec2Roles map[string]string) ([]detectedPaths, error) {
	logger := log.FromContext(ctx)
	var out []detectedPaths
	for _, a := range assets {
		if !isIAMAsset(a.Type) {
			continue
		}
		if err := analysisStopped(ctx); err != nil {
			return nil, err
		}

		principal, err := principalFromAsset(a)
		if err != nil {
			logger.Warn().Err(err).Str("asset_id", a.ID).Msg("ciem: read principal policies failed")
			continue
		}
		if a.Provider == asset.ProviderAWS {
			principal.Policies = append(principal.Policies, organizationPolicies[a.ID]...)
		}
		perms, err := effectivePermissions(principal)
		if err != nil {
			logger.Warn().Err(err).Str("asset_id", a.ID).Msg("ciem: evaluate permissions failed")
			continue
		}
		if principal.Provider == "aws" {
			if names := NotActionAllowPolicies(principal.Policies); len(names) > 0 {
				logger.Debug().Str("asset_id", a.ID).Strs("policies", names).
					Msg("ciem: NotAction Allow treated as Allow * (conservative over-approximation)")
			}
		}
		if len(perms) == 0 {
			continue
		}

		if unassumableInScope(a) {
			logger.Debug().Str("asset_id", a.ID).
				Msg("ciem: role assumable only by an AWS service's control plane; no attacker can hold its credentials, skipping privesc paths")
			continue
		}

		paths := DetectPrivescPaths(principal, perms)
		resolveSSMInstanceTargets(paths, ec2Roles)
		if len(paths) == 0 {
			continue
		}
		out = append(out, detectedPaths{asset: a, perms: perms, paths: paths, identityAdmin: identityAdmin(a, principal)})
	}
	return out, nil
}

// effectivePermissions dispatches to the right evaluator for each provider.
// AWS uses the full policy evaluator (boundaries, SCPs, explicit denies).
// GCP uses a shortcut: permissions are stored as comma-separated strings in
// Metadata["permissions"]. GCP IAM deny policies are not collected, so this
// allow-only view can over-report escalation.
func effectivePermissions(p Principal) ([]EffectivePermission, error) {
	if p.Provider == "gcp" {
		return buildGCPPermissions(p), nil
	}
	if p.Provider == "azure" {
		return buildAzurePermissions(p), nil
	}
	return EvaluateEffectivePermissions(p)
}

// buildGCPPermissions converts GCP's flat comma-separated permission list
// (stored by the GCP collector in Metadata["permissions"]) into EffectivePermissions
// without going through policy parsing. GCP IAM deny policies are not
// collected, so this allow-only view can retain unproven escalation candidates.
func buildGCPPermissions(p Principal) []EffectivePermission {
	raw := ""
	for _, pol := range p.Policies {
		if pol.Document != "" {
			raw = pol.Document
			break
		}
	}
	if raw == "" {
		return nil
	}
	var perms []EffectivePermission
	for _, perm := range strings.Split(raw, ",") {
		if perm = strings.TrimSpace(perm); perm != "" {
			perms = append(perms, EffectivePermission{
				Action:       perm,
				Resource:     "*",
				Effect:       "Allow",
				SourcePolicy: "gcp-metadata",
				Approximate:  true, // conditions, deny policies and target scopes are not evaluated
			})
		}
	}
	return perms
}

// worstSeverityScore returns the highest risk score implied by the detected
// privesc paths, clamped to never decrease below current.
func worstSeverityScore(paths []PrivescResult, current uint8, unproven func(rule string) bool) uint8 {
	score := current
	for _, p := range paths {
		if unproven != nil && unproven(p.Rule.ID) {
			score = max(score, unprovenScoreCap)
			continue
		}
		var s uint8
		switch p.Rule.Severity {
		case SeverityCritical:
			s = 85
		case SeverityHigh:
			s = 65
		case SeverityMedium:
			s = 45
		}
		if s > score {
			score = s
		}
	}
	return score
}

// privescScore is the risk score a principal gets from its detected privesc
// paths: the worst path severity, ceiling-limited by the principal's inbound
// assumability. The actions are real, but a role no attacker can get INTO
// without an IdP session (or a specific upstream principal) must not score
// like a wildcard-assumable one. Never decreases an existing score.
func privescScore(paths []PrivescResult, a asset.Asset, unproven func(rule string) bool) uint8 {
	score := worstSeverityScore(paths, a.RiskScore, unproven)
	if ceil := entryCap(a); ceil != 0 && score > ceil {
		if ceil < a.RiskScore {
			ceil = a.RiskScore // cap the bump, never decrease an existing score
		}
		score = ceil
	}
	return score
}

// entryCap returns a ceiling for the privesc score bump based on who can
// actually assume the role — the collector's trust-policy metadata
// (trust_entry, mfa_required_to_assume; see collect/aws trustEntryClass).
// IdP-only (Okta/Identity Center) or MFA-gated entry caps the bump at the
// medium band; entry limited to specific AWS principals caps just under high.
// Public/mixed/unknown entry gets the full score. 0 = no cap.
//
// Service-only entry is not capped: it is the definition of a workload role,
// and the workload's credential is what an attacker gets for free after an
// SSRF or RCE on it (the same reading as enrich's classifyRoleTrust).
// Applies to iam_role only — other principal types carry no trust policy.
func entryCap(a asset.Asset) uint8 {
	if a.Type != "iam_role" {
		return 0
	}
	switch {
	case a.Metadata["trust_entry"] == "federated",
		a.Metadata["mfa_required_to_assume"] == "true":
		return 45
	case a.Metadata["trust_entry"] == "cross_account",
		a.Metadata["trust_entry"] == "same_account":
		return 60
	}
	return 0
}

// isServiceOnlyLinkedRole reports an AWS service-linked role whose trust policy
// admits only AWS service principals. The service holds the credential and the
// permissions are the ones AWS wrote for it, so no attacker reaches the role and
// a path from it is not an escalation anyone can take (its IAM permissions are
// scoped, for example, to the roles AWS itself reserves for IAM Identity
// Center). Both facts are required: a role under the reserved path whose trust
// entry is anything else, or was not read, still raises its paths, and so does
// a customer workload role, which is service-only too but whose credential a
// compromised workload does yield.
func isServiceOnlyLinkedRole(a asset.Asset) bool {
	return isAWSServiceLinkedRole(a) && a.Metadata["trust_entry"] == TrustEntryServiceOnly
}

// PrivescNotApplicable reports a principal AnalyzeIAMAssets never raises a
// path for, whatever its permissions and whatever else the sweep read: the
// verdict rests on the principal's own ARN and trust policy alone
// (unassumableInScope). Its absence of findings is a definite "not
// applicable", so the lifecycle may resolve its old findings even on a
// partial sweep.
func PrivescNotApplicable(a asset.Asset) bool {
	return unassumableInScope(a)
}

// severityRank orders the bands so a cap can be applied by comparison.
func severityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityHigh:
		return 2
	case SeverityMedium:
		return 1
	default:
		return 0
	}
}

// capSeverity lowers a rule's finding severity by the principal's inbound
// assumability, mirroring entryCap in severity space: federated/MFA-gated
// entry caps at medium (hard to reach at all), specific-principal entry caps at
// high. Public/mixed/unknown entry keeps the rule's severity. iam_role only.
func capSeverity(sev string, a asset.Asset) string {
	ceil := ""
	switch entryCap(a) {
	case 45:
		ceil = SeverityMedium
	case 60:
		ceil = SeverityHigh
	}
	if ceil != "" && severityRank(sev) > severityRank(ceil) {
		return ceil
	}
	return sev
}

// ─── helpers ─────────────────────────────────────────────────────────────────

// scpPoliciesByAccount keeps applicability evidence intact until the shared
// principal-aware selector evaluates it. Legacy flat lists remain unknown.
func scpPoliciesByAccount(assets []asset.Asset) map[string][]Policy {
	out := map[string][]Policy{}
	for _, a := range assets {
		if a.Type == "aws_scp_set" && a.AccountID != "" {
			out[a.AccountID] = append(out[a.AccountID], Policy{Type: PolicyAWSOrganization, Document: a.Metadata[MetaAWSOrganization]})
		}
	}
	return out
}

func isIAMAsset(t string) bool {
	switch t {
	case "iam_role", "iam_user", "iam_group", "gcp_service_account",
		"azure_service_principal", "azure_managed_identity":
		return true
	}
	return false
}

// principalFromAsset builds a ciem.Principal from an asset, reading policies
// from the asset's metadata["policies"] field (JSON array of {type,document}).
// An unparseable policies field is an error, not an empty grant set: a
// principal with no readable permissions has no tier to state.
func principalFromAsset(a asset.Asset) (Principal, error) {
	p := Principal{
		ID:        a.ID,
		ARN:       a.ID,
		Name:      a.Name,
		Provider:  string(a.Provider),
		AccountID: a.AccountID,
		Type:      principalTypeFor(a.Type),
		Tags:      a.Tags,
	}

	switch a.Provider {
	case "gcp":
		// GCP collector stores permissions as a comma-separated string in
		// Metadata["permissions"]. Store it as a synthetic policy document so
		// buildGCPPermissions can read it via the Policies slice.
		if perms, ok := a.Metadata["permissions"]; ok && perms != "" {
			p.Policies = []Policy{{Type: PolicyIdentity, Document: perms}}
		}
	case "azure":
		// Azure collector stores each role assignment whole in
		// Metadata["role_grants"], plus the flattened union of all of them in
		// Metadata["permissions"]/["not_permissions"] (comma-separated) for display
		// and as the fallback when role_grants is absent. All three are
		// carried as synthetic policies; buildAzurePermissions prefers the per-role
		// form, which is the only one that evaluates each assignment independently
		// the way Azure does.
		if grants, ok := a.Metadata["role_grants"]; ok && grants != "" {
			p.Policies = append(p.Policies, Policy{Type: PolicyAzureRoleGrants, Document: grants})
		}
		if perms, ok := a.Metadata["permissions"]; ok && perms != "" {
			p.Policies = append(p.Policies, Policy{Type: PolicyIdentity, Document: perms})
		}
		if not, ok := a.Metadata["not_permissions"]; ok && not != "" {
			p.Policies = append(p.Policies, Policy{Type: PolicyAzureNotActions, Document: not})
		}
	default:
		if raw, ok := a.Metadata["policies"]; ok && raw != "" {
			policies, err := parsePolicies(raw)
			if err != nil {
				return Principal{}, fmt.Errorf("principalFromAsset %s: %w", a.ID, err)
			}
			p.Policies = policies
			if (a.Type == "iam_role" || a.Type == "iam_user") && boundaryReadUnknown(a.Metadata["permission_boundary_complete"], policies) {
				p.Policies = append(p.Policies, Policy{Type: PolicyBoundary, Incomplete: true})
			}
		}
		// A user's groups count beside its own policies; unread, they are an
		// unread policy (userGroupPolicies). A user whose own policies were not
		// read keeps what its groups grant, and the unread own set is an
		// unread policy too: the evaluation is approximate, so the user is
		// never admin from its groups alone, while every escalation its groups
		// give it is still found.
		if a.Type == "iam_user" {
			if _, read := a.Metadata["policies"]; !read {
				p.Policies = append(p.Policies, Policy{Name: "unread own policies", Type: PolicyIdentity, Incomplete: true})
			}
			groups, err := userGroupPolicies(a)
			if err != nil {
				return Principal{}, fmt.Errorf("principalFromAsset %s: %w", a.ID, err)
			}
			p.Policies = append(p.Policies, groups...)
		}
	}
	return p, nil
}

// userGroupPolicies returns what an IAM user holds through its groups. When
// the memberships or group policies were not read (MetaGroupPoliciesComplete
// not "true", a row stored before the collector read groups included), it is
// an unread identity policy: the evaluation is approximate and the principal
// is not graded (permissionDataObserved), never "nothing through its groups".
func userGroupPolicies(a asset.Asset) ([]Policy, error) {
	if a.Metadata[MetaGroupPoliciesComplete] != "true" {
		return []Policy{{Name: "unread group policies", Type: PolicyIdentity, Incomplete: true}}, nil
	}
	groups, err := parsePolicies(a.Metadata[MetaGroupPolicies])
	if err != nil {
		return nil, fmt.Errorf("group policies: %w", err)
	}
	return groups, nil
}

func principalTypeFor(assetType string) string {
	switch assetType {
	case "iam_role", "gcp_service_account", "azure_service_principal", "azure_managed_identity":
		return PrincipalRole
	case "iam_user":
		return PrincipalUser
	case "iam_group":
		return PrincipalGroup
	}
	return PrincipalRole
}

// parsePolicies decodes the policies JSON stored in asset metadata.
// The format matches what the AWS/GCP/Azure collectors write:
// [{type: "identity"|"boundary"|"scp", document: "<json>"}].
func parsePolicies(raw string) ([]Policy, error) {
	var stored []struct {
		Name       string `json:"name"`
		Type       string `json:"type"`
		Document   string `json:"document"`
		Incomplete bool   `json:"incomplete"`
	}
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return nil, fmt.Errorf("parsePolicies: %w", err)
	}
	out := make([]Policy, 0, len(stored))
	for _, s := range stored {
		t := s.Type
		if t == "" {
			t = PolicyIdentity
		}
		name := s.Name
		if name == "" {
			name = strings.ToLower(t) + "-policy"
		}
		out = append(out, Policy{Name: name, Type: t, Document: s.Document, Incomplete: s.Incomplete})
	}
	return out, nil
}

// A legacy asset may already contain its one attached boundary even without
// the newer completeness field. Honor that cap; the evaluator handles unread
// or malformed documents separately.
func boundaryReadUnknown(complete string, policies []Policy) bool {
	if complete != "" {
		return complete != "true"
	}
	for _, p := range policies {
		if p.Type == PolicyBoundary {
			return false
		}
	}
	return true
}
