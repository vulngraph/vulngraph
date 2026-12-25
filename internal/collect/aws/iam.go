package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"sync/atomic"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Access Advisor polling bounds. The job runs server-side and usually completes
// within a poll or two; we cap the wait so a slow job never stalls collection.
const (
	aaPollAttempts = 6
	aaPollInterval = 1500 * time.Millisecond
)

// iamAPI is the slice of the IAM SDK the user and root reads use — small
// enough to fake. The role read has its own (roleAPI, iam_roles.go).
type iamAPI interface {
	ListUsers(context.Context, *iam.ListUsersInput, ...func(*iam.Options)) (*iam.ListUsersOutput, error)
	ListAttachedUserPolicies(context.Context, *iam.ListAttachedUserPoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedUserPoliciesOutput, error)
	ListUserPolicies(context.Context, *iam.ListUserPoliciesInput, ...func(*iam.Options)) (*iam.ListUserPoliciesOutput, error)
	GetUserPolicy(context.Context, *iam.GetUserPolicyInput, ...func(*iam.Options)) (*iam.GetUserPolicyOutput, error)
	// A user's groups and their policies (iam_user_groups.go).
	ListGroupsForUser(context.Context, *iam.ListGroupsForUserInput, ...func(*iam.Options)) (*iam.ListGroupsForUserOutput, error)
	ListAttachedGroupPolicies(context.Context, *iam.ListAttachedGroupPoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedGroupPoliciesOutput, error)
	ListGroupPolicies(context.Context, *iam.ListGroupPoliciesInput, ...func(*iam.Options)) (*iam.ListGroupPoliciesOutput, error)
	GetGroupPolicy(context.Context, *iam.GetGroupPolicyInput, ...func(*iam.Options)) (*iam.GetGroupPolicyOutput, error)
	ListMFADevices(context.Context, *iam.ListMFADevicesInput, ...func(*iam.Options)) (*iam.ListMFADevicesOutput, error)
	GetLoginProfile(context.Context, *iam.GetLoginProfileInput, ...func(*iam.Options)) (*iam.GetLoginProfileOutput, error)
	GetPolicy(context.Context, *iam.GetPolicyInput, ...func(*iam.Options)) (*iam.GetPolicyOutput, error)
	GetPolicyVersion(context.Context, *iam.GetPolicyVersionInput, ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
	ListAccessKeys(context.Context, *iam.ListAccessKeysInput, ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error)
	// GetAccessKeyLastUsed reports when a key last signed a request — the "is this
	// long-lived key actually used, or a forgotten/leaked liability" signal.
	GetAccessKeyLastUsed(context.Context, *iam.GetAccessKeyLastUsedInput, ...func(*iam.Options)) (*iam.GetAccessKeyLastUsedOutput, error)
	// GetUser returns PermissionsBoundary for a user (ListUsers does not populate
	// it) — used to cap admin-ish user findings by their boundary.
	GetUser(context.Context, *iam.GetUserInput, ...func(*iam.Options)) (*iam.GetUserOutput, error)
	// GetAccountSummary reports account-level credential state (root access keys,
	// root MFA) — the only source for the account root user.
	GetAccountSummary(context.Context, *iam.GetAccountSummaryInput, ...func(*iam.Options)) (*iam.GetAccountSummaryOutput, error)
}

// staleKeyDays is the idle threshold (CIS AWS 1.x, aligned with the 90-day
// credential-hygiene window) past which an active access key counts as unused.
const staleKeyDays = 90

// collectIAM gathers IAM roles and users with their policy documents (attached
// managed, inline, and — for roles — the trust policy). Principals become assets
// whose metadata carries the policies the CIEM checks evaluate. Authentication
// is the connector's role assumption / static keys (baseConfig).
// Each attached managed policy is also emitted as a separate iam_policy asset
// with a has_policy edge from the principal to the policy.
func collectIAM(ctx context.Context, cfg map[string]string, accountID string, now time.Time) ([]asset.Asset, []asset.Edge, error) {
	awsCfg, err := baseConfig(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("collectIAM: %w", err)
	}
	// IAM is a global service; pin to the partition's home region.
	awsCfg.Region = globalRegionFor(awsCfg.Region)
	var throttles atomic.Int64
	client := iam.NewFromConfig(awsCfg, iamRetryer(&throttles))
	cache := newManagedPolicyCache(client)

	// One line a sweep, written however the read ends — a read the deadline
	// cut is the one whose time most needs explaining.
	started := time.Now()
	var rootTook, rolesTook, usersTook time.Duration
	defer func() {
		log.FromContext(ctx).Info().Str("account_id", accountID).
			Dur("root", rootTook).Dur("roles", rolesTook).Dur("users", usersTook).
			Dur("total", time.Since(started)).Int64("throttled_retries", throttles.Load()).
			Msg("iam collection timing")
	}()

	// Root first: one GetAccountSummary call carrying the highest-severity IAM
	// signal (root access keys / no MFA). Running it before the per-principal
	// policy crawl means IAM throttling or a deadline expiring mid-crawl can't
	// silently drop it.
	partition := partitionFor(cfg["region"])
	root, rootErr := collectRootAccount(ctx, client, partition, accountID, now)
	if rootErr != nil {
		log.FromContext(ctx).Warn().Err(rootErr).Str("account_id", accountID).
			Msg("iam root account collection failed — root-credential checks will not run this sweep")
	} else {
		rootDetails(ctx, client, partition, accountID, root.Metadata)
		if err := rootDetailError(root.Metadata); err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("account_id", accountID).
				Msg("iam root details unknown this sweep (check iam:ListVirtualMFADevices, iam:GenerateCredentialReport, iam:GetCredentialReport)")
		}
	}
	rootTook = time.Since(started)

	roleAssets, roleEdges, err := collectRoles(ctx, client, cache, accountID, now)
	rolesTook = time.Since(started) - rootTook
	if err != nil {
		return nil, nil, fmt.Errorf("collectIAM: %w", err)
	}
	userAssets, userEdges, err := collectUsers(ctx, client, cache, accountID, now)
	usersTook = time.Since(started) - rootTook - rolesTook
	if err != nil {
		return nil, nil, fmt.Errorf("collectIAM: %w", err)
	}
	assets := dedupePolicyAssets(append(roleAssets, userAssets...))
	// The account root is not returned by ListUsers — it was fetched separately
	// (above) so the "root has active access keys / no MFA" checks have an asset
	// to evaluate.
	if rootErr == nil {
		assets = append(assets, root)
	}
	return assets, append(roleEdges, userEdges...), nil
}

// iamRetryer gives IAM adaptive retries: the role and user reads fan out
// (iamConcurrency), and IAM throttles an account's calls as a whole, so the
// client must slow down rather than only retry. Every throttled retry is
// counted into throttles for the sweep's timing line.
//
// RetryMaxAttempts is cleared first: NewFromConfig wraps any Retryer in the
// ambient AWS_MAX_ATTEMPTS when it is non-zero (see route53Retryer).
func iamRetryer(throttles *atomic.Int64) func(*iam.Options) {
	return func(o *iam.Options) {
		o.RetryMaxAttempts = 0
		o.Retryer = throttleCounter{
			RetryerV2: retry.NewAdaptiveMode(func(ao *retry.AdaptiveModeOptions) {
				ao.StandardOptions = append(ao.StandardOptions, func(so *retry.StandardOptions) {
					so.MaxAttempts = 10
					so.MaxBackoff = 30 * time.Second
				})
			}),
			n: throttles,
		}
	}
}

// throttleCounter counts the retries a throttle caused.
type throttleCounter struct {
	awssdk.RetryerV2
	n *atomic.Int64
}

func (t throttleCounter) RetryDelay(attempt int, err error) (time.Duration, error) {
	if retry.IsErrorThrottles(retry.DefaultThrottles).IsErrorThrottle(err) == awssdk.TrueTernary {
		t.n.Add(1)
	}
	return t.RetryerV2.RetryDelay(attempt, err)
}

// collectRootAccount emits a synthetic iam_user asset for the account root from
// GetAccountSummary (root keys and MFA). Whether root has a password at all —
// console_access — comes from the credential report (rootDetails). Best-
// effort: on error the root asset is omitted rather than failing IAM collection,
// but the error is returned so the caller can log WHY — a silently dropped root
// asset hides critical root-credential findings.
func collectRootAccount(ctx context.Context, c iamAPI, partition, accountID string, now time.Time) (asset.Asset, error) {
	out, err := c.GetAccountSummary(ctx, &iam.GetAccountSummaryInput{})
	if err != nil {
		return asset.Asset{}, fmt.Errorf("collectRootAccount: GetAccountSummary: %w", err)
	}
	if out == nil {
		return asset.Asset{}, errors.New("collectRootAccount: empty GetAccountSummary response")
	}
	rootKeys := out.SummaryMap["AccountAccessKeysPresent"] // 1 if the root user has ≥1 access key
	rootMFA := out.SummaryMap["AccountMFAEnabled"]         // 1 if the root user has MFA enabled
	return asset.Asset{
		ID:        "arn:" + partition + ":iam::" + accountID + ":root",
		Name:      "root",
		Type:      "iam_user",
		Provider:  asset.ProviderAWS,
		Region:    "global",
		AccountID: accountID,
		Metadata: map[string]string{
			"root":             "true",
			"active_key_count": strconv.Itoa(int(rootKeys)),
			"mfa_enabled":      fmt.Sprintf("%t", rootMFA == 1),
		},
		DiscoveredAt: now,
		LastSeen:     now,
	}, nil
}

// userDetail is what GetUser adds to ListUsers: the boundary and the tags.
type userDetail struct {
	boundaryARN string
	// boundaryObserved distinguishes observed absence of a boundary from an
	// unread attachment.
	boundaryObserved bool
	tags             map[string]string
	read             bool // GetUser answered; false leaves the tags unknown
}

func getUserDetail(ctx context.Context, c iamAPI, userName string) userDetail {
	gu, err := c.GetUser(ctx, &iam.GetUserInput{UserName: &userName})
	if err != nil || gu == nil || gu.User == nil {
		return userDetail{}
	}
	d := userDetail{tags: iamTagMap(gu.User.Tags), read: true, boundaryObserved: true}
	if pb := gu.User.PermissionsBoundary; pb != nil {
		d.boundaryARN = awssdk.ToString(pb.PermissionsBoundaryArn)
		d.boundaryObserved = d.boundaryARN != ""
	}
	return d
}

// iamTagMap flattens IAM tags into the asset tag map (nil for none, as tagMap).
func iamTagMap(tags []iamtypes.Tag) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	m := make(map[string]string, len(tags))
	for _, t := range tags {
		if k := awssdk.ToString(t.Key); k != "" {
			m[k] = awssdk.ToString(t.Value)
		}
	}
	return m
}

// daysSince renders whole days between t and now as a metadata string.
func daysSince(now, t time.Time) string {
	return strconv.Itoa(int(now.Sub(t).Hours() / 24))
}

// collectUsers reads every user, then each user's policies, credentials and
// boundary at most iamConcurrency users at once.
func collectUsers(ctx context.Context, c iamAPI, cache *managedPolicyCache, accountID string, now time.Time) ([]asset.Asset, []asset.Edge, error) {
	var (
		listed []iamtypes.User
		marker *string
	)
	for {
		out, err := c.ListUsers(ctx, &iam.ListUsersInput{Marker: marker})
		if err != nil {
			return nil, nil, fmt.Errorf("collectUsers: %w", err)
		}
		listed = append(listed, out.Users...)
		if !out.IsTruncated {
			break
		}
		if err := checkTruncatedAdvance(marker, out.Marker); err != nil {
			return nil, nil, fmt.Errorf("collectUsers: %w", err)
		}
		marker = out.Marker
	}
	reads := make([]userRead, len(listed))
	groups := newGroupPolicyCache()
	if err := forEachBounded(len(listed), iamConcurrency, func(i int) error {
		reads[i] = readUser(ctx, c, cache, groups, listed[i], accountID, now)
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("collectUsers: %w", err)
	}
	var (
		assets               []asset.Asset
		edges                []asset.Edge
		credFail, policyFail int
	)
	for _, r := range reads {
		assets = append(assets, r.assets...)
		edges = append(edges, r.edges...)
		credFail += boolInt(r.credGap)
		policyFail += boolInt(r.policyGap)
	}
	if credFail > 0 || policyFail > 0 {
		log.FromContext(ctx).Warn().
			Str("account_id", accountID).Int("users", len(listed)).
			Int("credentials_unread", credFail).Int("policies_unread", policyFail).
			Msg("iam reads failed for some users — the affected keys are omitted (unknown) this sweep")
	}
	return assets, edges, nil
}

// userRead is one user's assets and what its reads left unknown.
type userRead struct {
	assets             []asset.Asset
	edges              []asset.Edge
	credGap, policyGap bool
}

func readUser(ctx context.Context, c iamAPI, cache *managedPolicyCache, groups *groupPolicyCache, u iamtypes.User, accountID string, now time.Time) userRead {
	name := awssdk.ToString(u.UserName)
	arn := awssdk.ToString(u.Arn)
	pp := userPolicies(ctx, c, cache, name, arn, accountID, now)
	out := userRead{assets: pp.assets, edges: pp.edges, policyGap: !pp.complete}
	policies := pp.docs
	userMeta, credGaps := userCredentials(ctx, c, name, now)
	out.credGap = credGaps > 0
	userMeta["path"] = awssdk.ToString(u.Path)
	if u.CreateDate != nil {
		userMeta["created_days"] = daysSince(now, *u.CreateDate) // same role as on roles: age gates "never used"
	}
	setCreatedAt(userMeta, u.CreateDate)
	// Password last used (days since last console login, -1 = never) —
	// straight from ListUsers, so it is always an observation.
	userMeta["password_last_used_days"] = "-1"
	if u.PasswordLastUsed != nil {
		userMeta["password_last_used_days"] = strconv.Itoa(int(now.Sub(*u.PasswordLastUsed).Hours() / 24))
	}
	// Scoped grants need their boundary too: escalation rules need not
	// require a wildcard identity Allow.
	detail := getUserDetail(ctx, c, name)
	if !detail.read {
		// The user's tags were not read, which is not "untagged".
		userMeta[asset.MetaTagsUnknown] = "true"
	}
	policies = withPermissionBoundary(ctx, cache, policies, userMeta, detail.boundaryARN, detail.boundaryObserved)
	// Same rule as roles: a partially read policy set is omitted, never
	// published as the user's whole grant.
	if pp.complete {
		userMeta["policies"] = encodePolicies(policies)
	}
	groupDocs, groupsRead := userGroupPolicies(ctx, c, cache, groups, name)
	userMeta[ciem.MetaGroupPoliciesComplete] = strconv.FormatBool(groupsRead)
	if groupsRead {
		userMeta[ciem.MetaGroupPolicies] = encodePolicies(groupDocs)
	}
	maps.Copy(userMeta, pp.grantMetadata())
	if pp.complete && isAdminish(ctx, arn, policies) {
		userMeta["admin"] = "true"
	}
	out.assets = append(out.assets, asset.Asset{
		ID:           arn,
		Name:         name,
		Type:         "iam_user",
		Provider:     asset.ProviderAWS,
		Region:       "global",
		AccountID:    accountID,
		Tags:         detail.tags,
		Metadata:     userMeta,
		DiscoveredAt: now,
		LastSeen:     now,
	})
	return out
}

// ─── trust-policy signals ────────────────────────────────────────────────────
//
// All four of these delegate to ciem.EvaluateTrustPolicy — the shared,
// deny-aware trust evaluator — rather than each scanning Allow statements on
// its own; an Allow-only parser here would grade an organization-confined
// trust as PUBLIC and miss the Deny-based MFA guardrail.
//
// Trust-entry class names are re-exported from ciem so the metadata vocabulary
// has one definition.
const (
	trustEntryPublic      = ciem.TrustEntryPublic
	trustEntryMixed       = ciem.TrustEntryMixed
	trustEntryFederated   = ciem.TrustEntryFederated
	trustEntryCrossAcct   = ciem.TrustEntryCrossAcct
	trustEntrySameAcct    = ciem.TrustEntrySameAcct
	trustEntryServiceOnly = ciem.TrustEntryServiceOnly
)

// trustHasWildcardPrincipal reports whether a role's trust policy genuinely
// admits any principal in any AWS account. A wildcard gated by a Condition that
// pins the caller (aws:PrincipalOrgID, aws:SourceAccount, …), or confined by a
// sibling Deny on such a key, is not a public trust; one gated only by TLS, MFA
// or an sts:ExternalId still is (see ciem.EvaluateTrustPolicy).
func trustHasWildcardPrincipal(doc string) bool {
	return ciem.EvaluateTrustPolicy(doc).PublicEntry
}

// trustRequiresMFA reports whether the role cannot be assumed without an
// MFA-authenticated session, whether enforced by a Condition on every Allow or by
// a Deny that blocks assumption when MFA is absent. This is a compensating-control
// signal for scoring: an MFA-gated privesc path is materially harder to exploit.
func trustRequiresMFA(doc string) bool {
	return ciem.EvaluateTrustPolicy(doc).RequiresMFA
}

// trustFederation classifies the identity-provider federation a role's trust
// policy relies on, returning the kind ("saml"|"oidc"|"") and the provider
// ARN/host. This is the signal that assumption is gated by an external IdP
// (Okta/Google/GitHub OIDC), not a raw key.
func trustFederation(doc string) (kind, provider string) {
	eval := ciem.EvaluateTrustPolicy(doc)
	return eval.FederationKind, eval.FederationProvider
}

// trustEntryClass classifies a role's inbound assumability and returns the
// concrete AWS principal ARNs that may assume it (for evidence in narratives),
// with any principal an explicit Deny excludes already removed. Service
// principals are neutral — they never make a role human-reachable, so "federated
// + services" still classifies as federated.
func trustEntryClass(doc, accountID string) (class string, awsPrincipals []string) {
	eval := ciem.EvaluateTrustPolicy(doc)
	return eval.EntryClass(accountID), eval.AWSPrincipals
}
