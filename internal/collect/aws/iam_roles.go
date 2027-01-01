package aws

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Roles are read from GetAccountAuthorizationDetails: each page carries up to
// a hundred roles with their trust policy, attached managed policies, inline
// policy documents and permission boundary, and the account's customer-managed
// policy documents. Reading them a role at a time (ListAttachedRolePolicies,
// ListRolePolicies, GetRolePolicy for each inline policy, GetRole for the
// boundary) cost three or more sequential calls a role, and about 3,500 roles
// held global services past the collection deadline every sweep.
//
// What the listing does not settle is read per role, at most iamConcurrency at
// once: the last-used date by GetRole, when the listing row has none, and the
// Access Advisor usage of an admin-ish role.

// iamConcurrency bounds the per-principal IAM calls in flight at once. The
// adaptive retryer (iamRetryer) slows the client down when IAM throttles.
const iamConcurrency = 6

// roleAPI is the IAM surface the role read needs.
type roleAPI interface {
	policyDocAPI
	GetAccountAuthorizationDetails(context.Context, *iam.GetAccountAuthorizationDetailsInput, ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error)
	// GetRole returns RoleLastUsed — the real "when was this role last
	// assumed" signal — for a role whose listing row carries no date.
	GetRole(context.Context, *iam.GetRoleInput, ...func(*iam.Options)) (*iam.GetRoleOutput, error)
	// Access Advisor: which services a principal has actually used. Async —
	// Generate returns a job id, Get polls it to completion.
	GenerateServiceLastAccessedDetails(context.Context, *iam.GenerateServiceLastAccessedDetailsInput, ...func(*iam.Options)) (*iam.GenerateServiceLastAccessedDetailsOutput, error)
	GetServiceLastAccessedDetails(context.Context, *iam.GetServiceLastAccessedDetailsInput, ...func(*iam.Options)) (*iam.GetServiceLastAccessedDetailsOutput, error)
}

// roleRead is one role's assets and what its reads left unknown.
type roleRead struct {
	assets      []asset.Asset
	edges       []asset.Edge
	getRole     bool // GetRole was called for the last-used date
	lastUnknown bool // the last-used date is unknown this sweep
	policyGap   bool // the policy set could not be fully read
	usage       bool // Access Advisor was asked
}

func collectRoles(ctx context.Context, c roleAPI, cache *managedPolicyCache, accountID string, now time.Time) ([]asset.Asset, []asset.Edge, error) {
	started := time.Now()
	roles, err := listRoleDetails(ctx, c, cache)
	if err != nil {
		return nil, nil, fmt.Errorf("collectRoles: %w", err)
	}
	listed := time.Since(started)
	cache.prefetch(ctx, roleManagedARNs(roles), iamConcurrency)
	prefetched := time.Since(started) - listed

	reads := make([]roleRead, len(roles))
	if err := forEachBounded(len(roles), iamConcurrency, func(i int) error {
		reads[i] = readRole(ctx, c, cache, roles[i], accountID, now)
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("collectRoles: %w", err)
	}

	var (
		assets                                            []asset.Asset
		edges                                             []asset.Edge
		getRoleCalls, lastUnknown, policyGaps, usageCalls int
	)
	for _, r := range reads {
		for i := range r.assets {
			// listRoleDetails fails the whole listing on any page error, so
			// every role here comes from a complete listing: CIEM may then
			// read what a pattern grant over this account's roles reaches.
			if r.assets[i].Type == "iam_role" && r.assets[i].Metadata != nil {
				r.assets[i].Metadata[ciem.MetaAWSRoleListingComplete] = "true"
			}
		}
		assets = append(assets, r.assets...)
		edges = append(edges, r.edges...)
		getRoleCalls += boolInt(r.getRole)
		lastUnknown += boolInt(r.lastUnknown)
		policyGaps += boolInt(r.policyGap)
		usageCalls += boolInt(r.usage)
	}
	// Counted, not logged per role: a throttled sweep would otherwise emit one
	// line per role. Absent last_used_days is invisible by design, so this is
	// the only place the operator learns HOW MUCH of the account's role
	// activity went unobserved this sweep.
	if lastUnknown > 0 {
		log.FromContext(ctx).Warn().
			Str("account_id", accountID).Int("roles", len(roles)).Int("get_role_failed", lastUnknown).
			Msg("iam GetRole failed for some roles — their last-used is unknown this sweep")
	}
	if policyGaps > 0 {
		log.FromContext(ctx).Warn().
			Str("account_id", accountID).Int("roles", len(roles)).Int("policies_unread", policyGaps).
			Msg("iam policy read failed for some roles — their policies metadata is omitted (unknown) this sweep")
	}
	log.FromContext(ctx).Info().Str("account_id", accountID).Int("roles", len(roles)).
		Int("get_role_calls", getRoleCalls).Int("access_advisor_calls", usageCalls).
		Dur("listing", listed).Dur("managed_documents", prefetched).
		Dur("per_role_reads", time.Since(started)-listed-prefetched).
		Msg("iam roles read")
	return assets, edges, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// listRoleDetails reads every role, and every customer-managed policy document
// into cache, from the authorization listing. Any page error fails the
// listing: a short role list would read as roles that no longer exist.
func listRoleDetails(ctx context.Context, c roleAPI, cache *managedPolicyCache) ([]iamtypes.RoleDetail, error) {
	var (
		roles  []iamtypes.RoleDetail
		marker *string
	)
	for {
		page, err := c.GetAccountAuthorizationDetails(ctx, &iam.GetAccountAuthorizationDetailsInput{
			Filter: []iamtypes.EntityType{iamtypes.EntityTypeRole, iamtypes.EntityTypeLocalManagedPolicy},
			Marker: marker,
		}, slowIAMReads)
		if err != nil {
			return nil, fmt.Errorf("listRoleDetails: iam:GetAccountAuthorizationDetails: %w", err)
		}
		roles = append(roles, page.RoleDetailList...)
		for _, p := range page.Policies {
			if doc, ok := defaultVersionDocument(p); ok {
				cache.put(awssdk.ToString(p.Arn), doc)
			}
		}
		if !page.IsTruncated {
			return roles, nil
		}
		if err := checkTruncatedAdvance(marker, page.Marker); err != nil {
			return nil, fmt.Errorf("listRoleDetails: %w", err)
		}
		marker = page.Marker
	}
}

// defaultVersionDocument is a listed managed policy's default-version
// document. ok is false when the listing did not carry it: the cache then
// fetches it like any other.
func defaultVersionDocument(p iamtypes.ManagedPolicyDetail) (string, bool) {
	if p.Arn == nil {
		return "", false
	}
	for _, v := range p.PolicyVersionList {
		if v.IsDefaultVersion && v.Document != nil {
			return decodePolicyDocument(*v.Document), true
		}
	}
	return "", false
}

// roleManagedARNs is every managed policy the roles name — attached or as a
// boundary — once each.
func roleManagedARNs(roles []iamtypes.RoleDetail) []string {
	seen := map[string]bool{}
	for _, r := range roles {
		for _, ap := range r.AttachedManagedPolicies {
			seen[awssdk.ToString(ap.PolicyArn)] = true
		}
		if pb := r.PermissionsBoundary; pb != nil {
			seen[awssdk.ToString(pb.PermissionsBoundaryArn)] = true
		}
	}
	delete(seen, "")
	return slices.Sorted(maps.Keys(seen))
}

// readRole renders one listed role.
func readRole(ctx context.Context, c roleAPI, cache *managedPolicyCache, r iamtypes.RoleDetail, accountID string, now time.Time) roleRead {
	name := awssdk.ToString(r.RoleName)
	arn := awssdk.ToString(r.Arn)
	pp := roleDetailPolicies(ctx, cache, r, accountID, now)
	out := roleRead{assets: pp.assets, edges: pp.edges, policyGap: !pp.complete}
	policies := pp.docs
	// Trust policy (who may assume this role).
	trustDoc := ""
	if r.AssumeRolePolicyDocument != nil {
		trustDoc = decodePolicyDocument(awssdk.ToString(r.AssumeRolePolicyDocument))
		policies = append(policies, policyDoc{Name: name + "-trust", Type: "trust", Document: trustDoc})
	}
	meta := map[string]string{"path": awssdk.ToString(r.Path)}
	// Age bounds what a "never used" last-used reading means: a role created
	// last week with no recorded use is new, not dormant.
	if r.CreateDate != nil {
		meta["created_days"] = daysSince(now, *r.CreateDate)
	}
	setCreatedAt(meta, r.CreateDate)
	// Last-used. A date on the listing row is an observation. A row without
	// one says nothing — the listing may simply not carry it — so GetRole is
	// asked, and only its answer can say "never used".
	lastUsed, lastUsedObserved := "", false
	if lu := r.RoleLastUsed; lu != nil && lu.LastUsedDate != nil {
		lastUsed, lastUsedObserved = daysSince(now, *lu.LastUsedDate), true
	} else {
		out.getRole = true
		lastUsed, lastUsedObserved = roleLastUsed(ctx, c, name, now)
		out.lastUnknown = !lastUsedObserved
	}
	// last_used_days is written ONLY when a read actually observed it — absent
	// means unknown (the repo-wide convention), never a never-used guess.
	// last_used_observed marks the value as positively observed, the same
	// promise sa_last_auth_observed_days makes for the GCP collector.
	if lastUsedObserved {
		meta["last_used_days"] = lastUsed
		meta["last_used_observed"] = "true"
	}
	// The permission boundary caps this role's effective permissions, so it
	// must be attached BEFORE anything evaluates them — CIEM privesc
	// detection, the allows_action/secret-access correlators, and isAdminish
	// below all read these policies and intersect the boundary in. A boundary
	// named without an ARN is unread, kept as an incomplete restriction.
	boundaryARN := ""
	if pb := r.PermissionsBoundary; pb != nil {
		boundaryARN = awssdk.ToString(pb.PermissionsBoundaryArn)
	}
	boundaryObserved := r.PermissionsBoundary == nil || boundaryARN != ""
	policies = withPermissionBoundary(ctx, cache, policies, meta, boundaryARN, boundaryObserved)
	// An incomplete policy set is a subset of the role's real grant:
	// publishing it as the whole would read as "this role grants less" and
	// close findings on what was merely unread, so it is omitted.
	if pp.complete {
		meta["policies"] = encodePolicies(policies)
	}
	maps.Copy(meta, pp.grantMetadata())
	// isAdminish runs once against the policy set, boundary included, so a
	// deny-all or narrowing boundary prevents the admin verdict rather than
	// having to be un-set afterwards. A partial set may omit a deny.
	if pp.complete && isAdminish(ctx, arn, policies) {
		meta["admin"] = "true"
		// Access Advisor is expensive (generate + poll), so admin-ish only.
		out.usage = true
		maps.Copy(meta, roleUsage(ctx, c, arn, now))
	}
	stampTrust(meta, trustDoc, accountID)
	stampGitHubOIDC(meta, ciem.InspectGitHubOIDCTrust(trustDoc))
	out.assets = append(out.assets, asset.Asset{
		ID:        arn,
		Name:      name,
		Type:      "iam_role",
		Provider:  asset.ProviderAWS,
		Region:    "global",
		AccountID: accountID,
		// GetAccountAuthorizationDetails returns the role's tags whole.
		Tags:         iamTagMap(r.Tags),
		Metadata:     meta,
		DiscoveredAt: now,
		LastSeen:     now,
	})
	return out
}

// stampTrust writes the keys derived from a role's trust policy.
func stampTrust(meta map[string]string, trustDoc, accountID string) {
	// Flag roles whose trust policy allows ANY principal to assume them — a
	// public AssumeRole misconfiguration (account-confused-deputy risk).
	//
	// Written on BOTH outcomes, gated on trustDoc having a real document to
	// evaluate (not on the predicate result): writing only on the positive
	// case would make "evaluated and not public" identical to "no trust
	// document available", and aws-iam-public-trust-policy reads exactly
	// this key.
	if trustDoc != "" {
		// Under its own key, not only inside `policies`: that key is omitted
		// when the identity-policy read was incomplete, and the trust
		// document, read in full from the listing, must still reach the
		// rules that derive who may assume this role.
		meta["trust_policy"] = trustDoc
		meta["public_trust"] = strconv.FormatBool(trustHasWildcardPrincipal(trustDoc))
		// Compensating-control signal for scoring: an MFA-gated or
		// IdP-federated assumption path is materially harder to exploit, so a
		// privesc finding on such a role is demoted.
		meta["mfa_required_to_assume"] = strconv.FormatBool(trustRequiresMFA(trustDoc))
	}
	if kind, provider := trustFederation(trustDoc); kind != "" {
		meta["federated_trust"] = kind
		meta["federated_provider"] = provider
		// Whether SAML is the ONLY way in: federated_trust is "saml" when any
		// statement trusts SAML, which a pipeline's OIDC statement beside it
		// does not make people-gated.
		eval := ciem.EvaluateTrustPolicy(trustDoc)
		meta["federated_saml_only"] = strconv.FormatBool(eval.SAMLOnly)
		// Every SAML provider, not only federated_provider's first one:
		// people from each must be named before the census counts them.
		if len(eval.SAMLProviders) > 0 {
			meta["federated_saml_providers"] = strings.Join(eval.SAMLProviders, ",")
		}
	}
	// Inbound assumability class + concrete entry principals — lets scoring
	// and narratives reason about who can actually reach this role (a
	// cross-account-only or IdP-only entry is a compensating control).
	if class, principals := trustEntryClass(trustDoc, accountID); class != "" {
		meta["trust_entry"] = class
		if len(principals) > 0 {
			// Sort BEFORE truncating: this set is rendered into one string, so
			// an unstable order would re-serialize the same set differently
			// every sweep and make the truncated principals arbitrary.
			principals = slices.Sorted(slices.Values(principals))
			if len(principals) > 5 {
				principals = principals[:5]
			}
			meta["trust_principals"] = strings.Join(principals, ",")
		}
	}
}

// roleNeverUsed is the last_used_days value for a role AWS positively reports as
// never used, or not used inside GetRole's ~400-day tracking window. It is a
// sentinel, not a day count — never render or do arithmetic on it as one. Written
// ONLY alongside last_used_observed=true; enrich mirrors it as neverUsedSentinel.
const roleNeverUsed = "9999"

// roleLastUsed reads a role's last-used date with GetRole. observed separates
// "GetRole said this role has no last-used date" (roleNeverUsed) from "GetRole
// failed": a failure is unknown, never never-used.
func roleLastUsed(ctx context.Context, c roleAPI, roleName string, now time.Time) (days string, observed bool) {
	gr, err := c.GetRole(ctx, &iam.GetRoleInput{RoleName: &roleName})
	if err != nil || gr == nil || gr.Role == nil {
		return "", false
	}
	if lu := gr.Role.RoleLastUsed; lu != nil && lu.LastUsedDate != nil {
		return daysSince(now, *lu.LastUsedDate), true
	}
	return roleNeverUsed, true
}

// roleUsage fetches IAM Access Advisor service-usage for one role, for
// right-sizing over-privileged roles with evidence ("admin granted, only 6 of 312
// services used in 90d"). Best-effort: any API error or poll timeout returns
// whatever was gathered so far (collection never fails on this).
func roleUsage(ctx context.Context, c roleAPI, arn string, now time.Time) (aa map[string]string) {
	aa = map[string]string{}

	gen, err := c.GenerateServiceLastAccessedDetails(ctx, &iam.GenerateServiceLastAccessedDetailsInput{Arn: &arn})
	if err != nil || gen.JobId == nil {
		return aa
	}
	for i := 0; i < aaPollAttempts; i++ {
		det, derr := c.GetServiceLastAccessedDetails(ctx, &iam.GetServiceLastAccessedDetailsInput{JobId: gen.JobId})
		if derr != nil {
			return aa
		}
		if det.JobStatus == iamtypes.JobStatusTypeInProgress {
			select {
			case <-ctx.Done():
				return aa
			case <-time.After(aaPollInterval):
			}
			continue
		}
		if det.JobStatus != iamtypes.JobStatusTypeCompleted {
			return aa
		}
		granted := len(det.ServicesLastAccessed)
		used := 0
		var usedSvcs []string
		var mostRecent time.Time
		for _, s := range det.ServicesLastAccessed {
			if s.LastAuthenticated == nil {
				continue
			}
			used++
			if ns := awssdk.ToString(s.ServiceNamespace); ns != "" {
				usedSvcs = append(usedSvcs, ns)
			}
			if s.LastAuthenticated.After(mostRecent) {
				mostRecent = *s.LastAuthenticated
			}
		}
		aa["aa_services_granted"] = strconv.Itoa(granted)
		aa["aa_services_used"] = strconv.Itoa(used)
		if len(usedSvcs) > 0 {
			if len(usedSvcs) > 40 {
				usedSvcs = usedSvcs[:40]
			}
			aa["aa_used_services"] = strings.Join(usedSvcs, ",")
		}
		if !mostRecent.IsZero() {
			aa["aa_last_used_days"] = strconv.Itoa(int(now.Sub(mostRecent).Hours() / 24))
		}
		return aa
	}
	return aa
}
