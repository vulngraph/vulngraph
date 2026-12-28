package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

var censusNow = time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)

func fresh() time.Time { return censusNow.Add(-2 * time.Hour) }
func stale() time.Time { return censusNow.Add(-60 * 24 * time.Hour) }

// principal builds one iam_user row the way the collector records it.
func principal(acct, name string, console bool) Principal {
	id := fmt.Sprintf("arn:aws:iam::%s:user/%s", acct, name)
	if name == "root" {
		id = fmt.Sprintf("arn:aws:iam::%s:root", acct)
	}
	return Principal{ID: id, Name: name, AccountID: acct, ConsoleAccess: console, ConsoleAccessKnown: true, LastSeen: fresh()}
}

func role(acct, name string, lastSeen time.Time) Role {
	return Role{
		ID:        fmt.Sprintf("arn:aws:iam::%s:role/%s", acct, name),
		Name:      name,
		AccountID: acct,
		LastSeen:  lastSeen,
	}
}

// This is the whole bug, reproduced at census scale: a population that the old
// "iam_user + human_identity" arithmetic would report as 8 humans is 3 people,
// 2 root principals and 3 programmatic credentials.
func TestBuildCensus_HumansDedupeAndExclude(t *testing.T) {
	in := censusInput{
		WorkloadRoleIDs: map[string]bool{},
		Principals: []Principal{
			// One human across four accounts, two spellings.
			principal("210000000001", "alex.example@example.com", true),
			principal("210000000004", "alex.example@example.com", true),
			principal("210000000023", "alex.example", true),
			principal("210000000024", "alex.example", true),
			// A second human, acquired-company domain.
			principal("444455556666", "sam.sample@example-corp.com", true),
			// A third human with no email at all.
			principal("123456789012", "Casey", true),
			// Root principals: privileged, not people.
			principal("123456789012", "root", true),
			principal("111122223333", "root", true),
			// Programmatic: no console access.
			principal("210000000002", "ci-runner", false),
			principal("444455556666", "bi-dashboard", false),
			principal("444455556666", "smtp-relay-user.20200101-000000", false),
			// The same CI credential replicated into a second account is one
			// service identity, not two.
			principal("210000000007", "ci-runner", false),
			// Login profile unreadable: neither a person nor key-only.
			principal("210000000008", "unread-user", false),
		},
	}
	// One programmatic row is flagged inactive by AWS.
	in.Principals[10].Inactive = true
	in.Principals[12].ConsoleAccessKnown = false

	c := buildCensus(in, censusNow)

	assert.Equal(t, 3, c.Humans.Distinct, "4+1+1 rows for 3 people")
	assert.Equal(t, 2, c.Humans.WithCorporateEmail)
	assert.Equal(t, 6, c.Humans.ConsolePrincipals, "the un-deduplicated rows stay visible")
	assert.Equal(t, 2, c.Humans.Excluded.RootPrincipals)
	assert.Equal(t, 4, c.Humans.Excluded.Programmatic)
	assert.Equal(t, 3, c.Humans.Excluded.ProgrammaticDistinct, "ci-runner in 2 accounts is 1 service identity")
	assert.Equal(t, 1, c.Humans.Excluded.ConsoleAccessUnknown)
	assert.Equal(t, 1, c.Humans.Excluded.InactivePrincipals)

	// The narrowing must reconcile: every raw row lands in exactly one class.
	assert.Equal(t,
		len(in.Principals),
		c.Humans.ConsolePrincipals+c.Humans.Excluded.RootPrincipals+c.Humans.Excluded.Programmatic+c.Humans.Excluded.ConsoleAccessUnknown,
		"root + programmatic + unknown + console must equal the raw iam_user count",
	)
}

// A federated human already holding IAM users must not be counted twice, and a
// federated human with no IAM user must not be missed — the exact failure that
// made the old tile exclude 100% of federated humans.
func TestBuildCensus_FederatedHumansUnionWithIAMUsers(t *testing.T) {
	in := censusInput{
		WorkloadRoleIDs: map[string]bool{},
		Principals: []Principal{
			principal("210000000001", "alex.example@example.com", true),
		},
		DirectoryIdentities: []directoryIdentity{
			// Same person, arriving from Identity Center.
			{ID: "sso_user:alex.example", Name: "alex.example", Provider: "aws", Email: "alex.example@example.com"},
			// Someone who only ever federates — invisible to the old tile.
			{ID: "sso_user:pat.sample", Name: "pat.sample", Provider: "aws", Email: "pat.sample@example.com"},
			// A directory identity from another source.
			{ID: "okta:jordan", Name: "jordan@example.com", Provider: "okta"},
		},
		SSOPermissionSets:   299,
		SSOGroups:           170,
		SSOGroupAssignments: 108,
	}

	c := buildCensus(in, censusNow)

	assert.Equal(t, 3, c.Humans.Distinct, "1 IAM/SSO overlap + 2 federated-only")
	assert.Equal(t, 3, c.Humans.Federation.DirectoryIdentities)
	assert.Equal(t, map[string]int{"aws": 2, "okta": 1}, c.Humans.Federation.DirectoryByProvider)
	assert.Equal(t, 299, c.Humans.Federation.SSOPermissionSets)
	assert.Equal(t, 170, c.Humans.Federation.SSOGroups)
	assert.Equal(t, 108, c.Humans.Federation.SSOGroupAssignments)
	assert.Zero(t, c.Humans.Federation.SSOUserAssignments,
		"an org that grants access only to groups has no user assignments to enumerate")
}

// A people count of 0 is a measurement only when a source that could name a
// person was read; otherwise distinct_known is false and the reason says why.
func TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead(t *testing.T) {
	unread := principal("210000000008", "unread-user", false)
	unread.ConsoleAccessKnown = false
	ssoRole := role("1", "AWSReservedSSO_AdministratorAccess_c0ffee", fresh())
	ssoRole.FederatedTrust = "saml"
	oktaRole := role("1", "okta-admin", fresh())
	oktaRole.FederatedTrust, oktaRole.FederatedProvider = "saml", "arn:aws:iam::1:saml-provider/Okta"
	adfsRole := role("1", "adfs-admin", fresh())
	adfsRole.FederatedTrust, adfsRole.FederatedProvider = "saml", "arn:aws:iam::1:saml-provider/ADFS"
	oktaMapped := map[string]string{"arn:aws:iam::1:saml-provider/Okta": "okta"}
	bothMapped := map[string]string{"arn:aws:iam::1:saml-provider/Okta": "okta", "arn:aws:iam::1:saml-provider/GWS": "google"}
	// federated_provider names the mapped provider first; the unmapped one is
	// only in the full list.
	twoIdPRole := role("1", "two-idps", fresh())
	twoIdPRole.FederatedTrust, twoIdPRole.FederatedProvider = "saml", "arn:aws:iam::1:saml-provider/Okta"
	twoIdPRole.SAMLProviders = []string{"arn:aws:iam::1:saml-provider/GWS", "arn:aws:iam::1:saml-provider/Okta"}
	google := directoryIdentity{ID: "google:p@example.com", Name: "p@example.com", Provider: "google"}
	icUser := directoryIdentity{ID: "sso_user:alex", Name: "alex", Provider: "aws", Email: "alex@example.com"}
	ciRole := role("1", "github-deploy", fresh())
	ciRole.FederatedTrust = "oidc"
	okta := directoryIdentity{ID: "okta:j", Name: "j@example.com", Provider: "okta"}
	for name, tc := range map[string]struct {
		in           censusInput
		wantKnown    bool
		wantReason   string
		wantDistinct int
	}{
		"nothing collected": {in: censusInput{}, wantReason: "no identity source is collected"},
		"only roles and workloads": {
			in:         censusInput{Roles: []Role{role("111122223333", "app", fresh())}, NativeWorkloads: []nativeWorkloadGroup{{Type: "gcp_service_account", Provider: "gcp", Count: 4}}},
			wantReason: "no identity source is collected",
		},
		"every IAM user's console access unread": {
			in: censusInput{Principals: []Principal{unread}}, wantReason: "no IAM user's console access was read",
		},
		"IAM read, only key-only users": {in: censusInput{Principals: []Principal{principal("1", "ci-runner", false)}}, wantKnown: true},
		"only the root, from the account summary": {
			in: censusInput{Principals: []Principal{principal("1", "root", true)}}, wantReason: "no IAM user's console access was read",
		},
		"roots and unread users": {
			in: censusInput{Principals: []Principal{principal("1", "root", true), unread}}, wantReason: "no IAM user's console access was read",
		},
		"IAM read with people":            {in: censusInput{Principals: []Principal{unread, principal("1", "alex", true)}}, wantKnown: true},
		"directory identities alone":      {in: censusInput{DirectoryIdentities: []directoryIdentity{{ID: "okta:j", Name: "j@example.com", Provider: "okta"}}}, wantKnown: true},
		"directory identity, no email":    {in: censusInput{DirectoryIdentities: []directoryIdentity{{ID: "gh:x", Provider: "github"}}}, wantKnown: true},
		"unread IAM users plus directory": {in: censusInput{Principals: []Principal{unread}, DirectoryIdentities: []directoryIdentity{{ID: "okta:j", Name: "j", Provider: "okta"}}}, wantKnown: true},
		// The live shape: IAM users read, 0 console users, and people landing
		// through Identity Center roles nobody collected the directory for.
		"SSO roles, IAM read, no directory": {
			in:         censusInput{Principals: []Principal{principal("1", "ci-runner", false)}, Roles: []Role{ssoRole}},
			wantReason: "people sign in through SSO (1 AWSReservedSSO_* roles, Identity Center users not collected)",
		},
		"SSO roles beside IAM console users": {
			in:           censusInput{Principals: []Principal{principal("1", "alex", true)}, Roles: []Role{ssoRole}},
			wantReason:   "connect the identity provider that names them",
			wantDistinct: 1,
		},
		"permission sets without landing roles": {
			in: censusInput{Principals: []Principal{principal("1", "ci-runner", false)}, SSOPermissionSets: 3}, wantReason: "SSO (3 Identity Center permission sets,",
		},
		"Identity Center groups alone": {
			in: censusInput{Principals: []Principal{principal("1", "ci-runner", false)}, SSOGroups: 2}, wantReason: "SSO (2 Identity Center groups,",
		},
		"a SAML-trusting role": {
			in: censusInput{Principals: []Principal{principal("1", "ci-runner", false)}, Roles: []Role{oktaRole}}, wantReason: "SAML federation (1 roles trust a SAML provider not mapped to a collected directory)",
		},
		"an OIDC role is machine federation":              {in: censusInput{Principals: []Principal{principal("1", "ci-runner", false)}, Roles: []Role{ciRole}}, wantKnown: true},
		"SSO and mapped Okta SAML, both directories read": {in: censusInput{Roles: []Role{ssoRole, oktaRole}, SSOPermissionSets: 3, DirectoryIdentities: []directoryIdentity{okta, icUser}, SAMLDirectories: oktaMapped}, wantKnown: true},
		// A directory names its own people, not another door's.
		"SSO roles with only an Okta directory": {
			in: censusInput{Roles: []Role{ssoRole}, DirectoryIdentities: []directoryIdentity{okta}}, wantReason: "people sign in through SSO (1 AWSReservedSSO_* roles, Identity Center users not collected)", wantDistinct: 1,
		},
		"Okta SAML role with only Identity Center users": {
			in: censusInput{Roles: []Role{oktaRole}, DirectoryIdentities: []directoryIdentity{icUser}}, wantReason: "SAML federation (1 roles trust", wantDistinct: 1,
		},
		"a SAML provider no directory is collected for": {
			in: censusInput{Roles: []Role{adfsRole}, DirectoryIdentities: []directoryIdentity{okta, icUser}}, wantReason: "SAML federation (1 roles trust", wantDistinct: 2,
		},
		"SSO named by Identity Center users":               {in: censusInput{Roles: []Role{ssoRole}, DirectoryIdentities: []directoryIdentity{icUser}}, wantKnown: true},
		"Okta SAML mapped to the collected Okta directory": {in: censusInput{Roles: []Role{oktaRole}, DirectoryIdentities: []directoryIdentity{okta}, SAMLDirectories: oktaMapped}, wantKnown: true},
		// A provider's name proves nothing: an unmapped provider called Okta is
		// not the collected Okta tenant (a second tenant, okta-legacy, NotOkta).
		"Okta-named SAML provider, not mapped": {
			in: censusInput{Roles: []Role{oktaRole}, DirectoryIdentities: []directoryIdentity{okta}}, wantReason: "not mapped to a collected directory", wantDistinct: 1,
		},
		// Every provider the trust admits must be named: mapped A beside
		// unmapped B is a door nobody named.
		"two SAML providers, only one mapped": {
			in: censusInput{Roles: []Role{twoIdPRole}, DirectoryIdentities: []directoryIdentity{okta}, SAMLDirectories: oktaMapped}, wantReason: "not mapped to a collected directory", wantDistinct: 1,
		},
		"two SAML providers, both mapped and collected": {
			in: censusInput{Roles: []Role{twoIdPRole}, DirectoryIdentities: []directoryIdentity{okta, google}, SAMLDirectories: bothMapped}, wantKnown: true,
		},
		"mapped to a directory that is not collected": {
			in: censusInput{Roles: []Role{oktaRole}, DirectoryIdentities: []directoryIdentity{icUser}, SAMLDirectories: oktaMapped}, wantReason: "not mapped to a collected directory", wantDistinct: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			tc.in.WorkloadRoleIDs = map[string]bool{}
			c := buildCensus(tc.in, censusNow)
			assert.Equal(t, tc.wantKnown, c.Humans.DistinctKnown)
			if tc.wantKnown {
				assert.Empty(t, c.Humans.UnknownReason)
				return
			}
			assert.Equal(t, tc.wantDistinct, c.Humans.Distinct, "unmeasured, distinct is only the IAM console users named")
			assert.Contains(t, c.Humans.UnknownReason, tc.wantReason)

			raw, err := json.Marshal(c.Humans)
			require.NoError(t, err)
			assert.Contains(t, string(raw), `"distinct_known":false`, "the flag is on the wire, never omitted")
		})
	}
}

// Roles split by purpose, with the SSO roles landing on the human side and the
// stale account's roles flagged rather than silently counted as current.
func TestBuildCensus_RolesSplitByPurpose(t *testing.T) {
	lambdaRole := role("210000000021", "billing-webhook-prod", fresh())
	ecsRole := role("210000000021", "billing-task", stale())
	in := censusInput{
		WorkloadRoleIDs: map[string]bool{lambdaRole.ID: true, ecsRole.ID: true},
		Roles: []Role{
			lambdaRole,
			ecsRole,
			role("210000000021", "AWSReservedSSO_InfraEngineerAccess_c0ffee", fresh()),
			role("210000000021", "AWSReservedSSO_AdministratorAccess_dead", stale()),
			role("1", "cdk-hnb659fds-cfn-exec-role-1-eu-west-1", fresh()),
			{ID: "arn:aws:iam::1:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling", Name: "AWSServiceRoleForAutoScaling", AccountID: "1", LastSeen: fresh()},
			role("1", "legacy-migration-2019", stale()),
		},
	}
	// Identity Center landing roles trust its SAML provider; so does a role an
	// outside IdP signs people into.
	in.Roles[2].FederatedTrust, in.Roles[3].FederatedTrust, in.Roles[6].FederatedTrust = "saml", "saml", "saml"

	c := buildCensus(in, censusNow)

	assert.Equal(t, 7, c.Roles.Total)
	assert.Equal(t, map[string]int{
		"workload":         2,
		"human_federation": 2,
		"platform":         2,
		"unattributed":     1,
	}, c.Roles.ByClass)
	assert.Equal(t, map[string]int{
		"workload":         1,
		"human_federation": 1,
		"unattributed":     1,
	}, c.Roles.StaleByClass, "platform roles here are all fresh")

	// The SSO roles are surfaced as human federation surface, not machine roles.
	assert.Equal(t, 2, c.Humans.Federation.SSOFederationRoles)
	assert.Equal(t, 1, c.Humans.Federation.SAMLFederationRoles, "an SSO role trusting SAML is not counted twice")

	// The classes partition the total — nothing is dropped or double-counted.
	sum := 0
	for _, n := range c.Roles.ByClass {
		sum += n
	}
	assert.Equal(t, c.Roles.Total, sum)
}

// The workload tile must span clouds, and the AWS side must come from the
// graph's workload evidence rather than from the whole role population.
func TestBuildCensus_WorkloadsAreCrossCloud(t *testing.T) {
	lambdaRole := role("210000000021", "billing-webhook-prod", fresh())
	in := censusInput{
		WorkloadRoleIDs: map[string]bool{lambdaRole.ID: true},
		Roles: []Role{
			lambdaRole,
			role("1", "legacy-migration-2019", fresh()),
		},
		NativeWorkloads: []nativeWorkloadGroup{
			{Provider: "gcp", Type: "gcp_service_account", Count: 2000},
			{Provider: "kubernetes", Type: "k8s_service_account", Count: 300},
			{Provider: "azure", Type: "azure_service_principal", Count: 20},
		},
		GCPDefaultServiceAccounts:   200,
		RolesReferencedNotCollected: 5,
		Principals: []Principal{
			principal("210000000002", "ci-runner", false),
		},
	}

	c := buildCensus(in, censusNow)

	assert.Equal(t, 2321, c.Workloads.Total, "1 AWS workload role + 2000 + 300 + 20")
	assert.Equal(t, map[string]int{"aws": 1, "gcp": 2000, "kubernetes": 300, "azure": 20}, c.Workloads.ByProvider)
	assert.Equal(t, map[string]int{
		"iam_role":                1,
		"gcp_service_account":     2000,
		"k8s_service_account":     300,
		"azure_service_principal": 20,
	}, c.Workloads.ByType)
	assert.Equal(t, 200, c.Workloads.GCPDefaultServiceAccounts, "Google-created defaults stay visible")
	assert.Equal(t, 5, c.Workloads.RolesReferencedNotCollected)

	// The narrowing rule: programmatic IAM users excluded from the human count
	// are workload identities and must be visible on this side.
	assert.Equal(t, 1, c.Workloads.ProgrammaticIAMUsers)

	byProvider, byType := 0, 0
	for _, n := range c.Workloads.ByProvider {
		byProvider += n
	}
	for _, n := range c.Workloads.ByType {
		byType += n
	}
	assert.Equal(t, c.Workloads.Total, byProvider)
	assert.Equal(t, c.Workloads.Total, byType)
}

// Roles an EKS cluster's OIDC provider may assume, with no edge naming the
// service account, are their own class: not proven workloads (outside Total),
// not unattributed, and the reason says the cluster is not connected.
func TestBuildCensus_EKSTrustOnlyRolesAreNamed(t *testing.T) {
	irsa := func(name string) Role {
		r := role("111122223333", name, fresh())
		r.FederatedTrust = "oidc"
		r.FederatedProvider = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE0123"
		return r
	}
	proven := irsa("proven-irsa")
	in := censusInput{
		WorkloadRoleIDs: map[string]bool{proven.ID: true},
		Roles:           []Role{proven, irsa("app-a"), irsa("app-b"), role("1", "legacy-migration-2019", fresh())},
	}

	c := buildCensus(in, censusNow)

	assert.Equal(t, map[string]int{"workload": 1, "workload_trust_only": 2, "unattributed": 1}, c.Roles.ByClass)
	assert.Equal(t, 1, c.Workloads.Total, "trust alone proves no workload runs as the role")
	assert.Equal(t, 2, c.Workloads.TrustOnlyRoles)
	assert.Contains(t, c.Workloads.TrustOnlyUnknownReason, "2 roles trust an EKS cluster's OIDC provider, but no Kubernetes cluster is connected")

	in.NativeWorkloads = []nativeWorkloadGroup{{Provider: "kubernetes", Type: "k8s_service_account", Count: 10}}
	c = buildCensus(in, censusNow)
	assert.Contains(t, c.Workloads.TrustOnlyUnknownReason, "no collected Kubernetes service account is annotated with them")

	c = buildCensus(censusInput{WorkloadRoleIDs: map[string]bool{}}, censusNow)
	assert.Empty(t, c.Workloads.TrustOnlyUnknownReason)
}

// EC2 instance-profile roles are workload identities: has_role is part of the
// workload evidence the census reads, so the census and the page's workload
// preset agree (TestWorkloadPresetMatchesTheCensus).
func TestWorkloadRoleQueriesReadInstanceProfiles(t *testing.T) {
	assert.Contains(t, WorkloadRoleEdgeTypes, "has_role")
	for _, q := range []string{identityWorkloadRoles, identityRolesReferencedNotCollected} {
		assert.Contains(t, q, workloadRoleEdgeCond)
		assert.Contains(t, q, "src_type != 'human_identity'", "a person's federation is not a workload")
	}
}

// correlate draws executes_as only to a role the inventory holds, so a
// workload running as an uncollected role shows it in its exec_role
// declaration alone. The census reads that declaration, on every type the
// blast walk's floor reads it on, so the census and the walk agree.
func TestRolesReferencedNotCollectedReadsExecRoleDeclarations(t *testing.T) {
	q := identityRolesReferencedNotCollected
	require.Contains(t, q, "JSONExtractString(metadata, '"+graphschema.ExecRoleKey+"')")
	for _, typ := range graphschema.ExecRoleTypes {
		require.Contains(t, q, "'"+typ+"'")
	}
	require.Contains(t, q, "UNION ALL", "the edges stay a source too")
	require.Equal(t, 2, strings.Count(q, execRoleTypes), "every exec_role type is read and judged at its newest version")
	require.Contains(t, q, "match(role, '"+awsRoleARN+"')", "only IAM role declarations are counted")
	require.NotContains(t, q, "FROM assets FINAL\n\t\t\tWHERE type IN", "the declarations are read in the argMax form")
	require.Contains(t, q, "WHERE role NOT IN (SELECT id FROM assets FINAL WHERE type = 'iam_role'",
		"both sources are compared with the collected roles")

	re := regexp.MustCompile(awsRoleARN)
	require.True(t, re.MatchString("arn:aws:iam::111111111111:role/forwarder-role"))
	require.True(t, re.MatchString("arn:aws-us-gov:iam::111111111111:role/x"))
	require.False(t, re.MatchString("serviceAccount:app@project.iam.gserviceaccount.com"), "a GCP service account is no IAM role")
	require.False(t, re.MatchString("arn:aws:iam::111111111111:user/alice"))
}

// A long-stale account must be reported, ranked, and capped — the mechanism
// that stops a dead account inflating a "current" figure invisibly.
func TestBuildCensus_StalenessIsExposed(t *testing.T) {
	in := censusInput{
		WorkloadRoleIDs: map[string]bool{},
		Roles: []Role{
			role("210000000021", "a", stale()),
			role("210000000021", "b", stale()),
			role("999", "c", fresh()),
		},
		Principals:  []Principal{principal("999", "Casey", true)},
		StaleByType: map[string]int{"gcp_service_account": 0},
		TotalByType: map[string]int{"gcp_service_account": 2000},
		StaleAccounts: []StaleAccount{
			{AccountID: "small", Count: 3, LastSeen: stale(), AgeDays: 60},
			{AccountID: "210000000021", Count: 2500, LastSeen: stale(), AgeDays: 60},
		},
	}

	c := buildCensus(in, censusNow)

	assert.Equal(t, 30, c.Staleness.ThresholdDays)
	assert.Equal(t, 2, c.Staleness.StaleByType["iam_role"])
	assert.Equal(t, 3, c.Staleness.TotalByType["iam_role"])
	assert.Equal(t, 0, c.Staleness.StaleByType["iam_user"])
	assert.Equal(t, 1, c.Staleness.TotalByType["iam_user"])
	assert.Equal(t, 2000, c.Staleness.TotalByType["gcp_service_account"])
	require.Len(t, c.Staleness.StaleAccounts, 2)
	assert.Equal(t, "210000000021", c.Staleness.StaleAccounts[0].AccountID, "worst offender first")
	assert.Equal(t, 60, c.Staleness.StaleAccounts[0].AgeDays)
}

func TestBuildCensus_StaleAccountsCapped(t *testing.T) {
	in := censusInput{WorkloadRoleIDs: map[string]bool{}}
	for i := range maxStaleAccounts + 10 {
		in.StaleAccounts = append(in.StaleAccounts, StaleAccount{
			AccountID: fmt.Sprintf("acct-%02d", i), Count: i, LastSeen: stale(), AgeDays: 60,
		})
	}
	c := buildCensus(in, censusNow)
	assert.Len(t, c.Staleness.StaleAccounts, maxStaleAccounts)
	assert.Equal(t, maxStaleAccounts+9, c.Staleness.StaleAccounts[0].Count, "ranked by size")
	assert.Equal(t, maxStaleAccounts+10, c.Staleness.StaleAccountsTotal)
	assert.True(t, c.Staleness.StaleAccountsTruncated, "a capped list says it is capped")

	in.StaleAccounts = in.StaleAccounts[:maxStaleAccounts]
	c = buildCensus(in, censusNow)
	assert.Equal(t, maxStaleAccounts, c.Staleness.StaleAccountsTotal)
	assert.False(t, c.Staleness.StaleAccountsTruncated, "a list that fits is whole")
}

// ── Service ──────────────────────────────────────────────────────────────────

type fakeRepo struct {
	in    censusInput
	err   error
	calls int
}

type censusAWSAccounts map[string]string

func (a censusAWSAccounts) AccountsByConnector(context.Context) (map[string]string, error) {
	return a, nil
}

func TestCensus_FirstSweepWithoutGlobalServices(t *testing.T) {
	svc := NewService(&fakeRepo{}).WithAWSAccounts(censusAWSAccounts{"connector": "123456789012"})
	c, err := svc.Census(context.Background())
	require.NoError(t, err)
	require.False(t, c.Roles.RolesKnown)
	require.Equal(t, []string{"123456789012"}, c.Roles.AccountsUnread)
}

func (f *fakeRepo) censusInput(context.Context, time.Time) (censusInput, error) {
	f.calls++
	if f.err != nil {
		return censusInput{}, f.err
	}
	return f.in, nil
}

func TestService_CachesCensus(t *testing.T) {
	repo := &fakeRepo{in: censusInput{
		WorkloadRoleIDs: map[string]bool{},
		Principals:      []Principal{principal("1", "Casey", true)},
	}}
	svc := NewService(repo)
	now := censusNow
	svc.now = func() time.Time { return now }

	c, err := svc.Census(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, c.Humans.Distinct)
	assert.Equal(t, censusNow, c.GeneratedAt)

	_, err = svc.Census(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, repo.calls, "second call inside the TTL is served from cache")

	now = censusNow.Add(cacheTTL + time.Second)
	_, err = svc.Census(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, repo.calls, "the census is recomputed once the TTL lapses")
}

func TestService_PropagatesRepoError(t *testing.T) {
	svc := NewService(&fakeRepo{err: errors.New("clickhouse down")})
	_, err := svc.Census(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "clickhouse down")
}

// The census counts identities, not rows: the assets table dedupes on
// (type, id), so count() over FINAL can see one id twice, and an ungated read
// counts dead and declaration-only rows as live identities.
func TestIdentityQueriesCountDistinctIDs(t *testing.T) {
	assetReads := map[string]string{
		"principals":       identityPrincipals,
		"roles":            identityRoles,
		"directory":        identityDirectory,
		"native workloads": identityNativeWorkloads,
		"gcp defaults":     identityGCPDefaults,
		"sso counts":       identitySSOCounts,
		"stale accounts":   identityStaleAccounts,
		"uncollected":      identityRolesReferencedNotCollected,
		"account sweeps":   identityAccountSweeps,
	}
	for name, q := range assetReads {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, q, asset.InventoryReadCond, "every assets read applies the inventory gate")
			// The gate's own subquery is a max(), not a count; strip it first.
			body := strings.ReplaceAll(q, asset.InventoryReadCond, "")
			require.NotContains(t, body, "count()")
			require.NotContains(t, body, "countIf(")
		})
	}
	for _, q := range []string{identityNativeWorkloads, identityGCPDefaults, identitySSOCounts, identityStaleAccounts} {
		require.Contains(t, q, "uniqExact")
	}
}

func TestBuildCensus_NoStaleAccountsMarshalsEmptyArray(t *testing.T) {
	c := buildCensus(censusInput{WorkloadRoleIDs: map[string]bool{}}, censusNow)

	b, err := json.Marshal(c.Staleness)
	require.NoError(t, err)
	assert.Contains(t, string(b), `"stale_accounts":[]`)
}

func TestParseSAMLDirectories(t *testing.T) {
	got, err := ParseSAMLDirectories(" arn:aws:iam::1:saml-provider/Okta=okta, arn:aws:iam::2:saml-provider/GWS=google ,")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"arn:aws:iam::1:saml-provider/Okta": "okta", "arn:aws:iam::2:saml-provider/GWS": "google"}, got)

	same, err := ParseSAMLDirectories("arn:aws:iam::1:saml-provider/Okta=okta,arn:aws:iam::1:saml-provider/Okta=okta")
	require.NoError(t, err, "the same mapping twice is not a conflict")
	assert.Equal(t, map[string]string{"arn:aws:iam::1:saml-provider/Okta": "okta"}, same)
	_, err = ParseSAMLDirectories("arn:aws:iam::1:saml-provider/Okta=okta,arn:aws:iam::1:saml-provider/Okta=google")
	require.ErrorContains(t, err, "mapped to both okta and google")

	empty, err := ParseSAMLDirectories("")
	require.NoError(t, err)
	assert.Empty(t, empty)

	for _, bad := range []string{
		"Okta=okta",                               // not an ARN
		"arn:aws:iam::1:oidc-provider/x=okta",     // not a SAML provider
		"arn:aws:iam::1:saml-provider/Okta",       // no directory
		"arn:aws:iam::1:saml-provider/Okta=azure", // no collected directory of that name
	} {
		_, err := ParseSAMLDirectories(bad)
		assert.Error(t, err, bad)
	}
}

// The configured mapping reaches the census: without it a SAML provider's
// people are never named.
func TestService_AppliesTheSAMLMapping(t *testing.T) {
	r := role("1", "okta-admin", fresh())
	r.FederatedTrust, r.FederatedProvider = "saml", "arn:aws:iam::1:saml-provider/Okta"
	in := censusInput{WorkloadRoleIDs: map[string]bool{}, Roles: []Role{r}, DirectoryIdentities: []directoryIdentity{{ID: "okta:j", Name: "j@example.com", Provider: "okta"}}}

	c, err := NewService(&fakeRepo{in: in}).Census(context.Background())
	require.NoError(t, err)
	assert.False(t, c.Humans.DistinctKnown)

	c, err = NewService(&fakeRepo{in: in}).WithSAMLDirectories(map[string]string{r.FederatedProvider: "okta"}).Census(context.Background())
	require.NoError(t, err)
	assert.True(t, c.Humans.DistinctKnown)
}
