package aws

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// legacyRoleFake is the per-role IAM surface the role fixtures in these tests
// are written in (ListRoles, then each role's attachments, inline documents
// and GetRole); listed serves such a fixture as the authorization listing the
// collector reads.
type legacyRoleFake interface {
	policyDocAPI
	ListRoles(context.Context, *iam.ListRolesInput, ...func(*iam.Options)) (*iam.ListRolesOutput, error)
	ListAttachedRolePolicies(context.Context, *iam.ListAttachedRolePoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error)
	ListRolePolicies(context.Context, *iam.ListRolePoliciesInput, ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error)
	GetRolePolicy(context.Context, *iam.GetRolePolicyInput, ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error)
	GetRole(context.Context, *iam.GetRoleInput, ...func(*iam.Options)) (*iam.GetRoleOutput, error)
	GenerateServiceLastAccessedDetails(context.Context, *iam.GenerateServiceLastAccessedDetailsInput, ...func(*iam.Options)) (*iam.GenerateServiceLastAccessedDetailsOutput, error)
	GetServiceLastAccessedDetails(context.Context, *iam.GetServiceLastAccessedDetailsInput, ...func(*iam.Options)) (*iam.GetServiceLastAccessedDetailsOutput, error)
}

type listedRoles struct{ legacyRoleFake }

func listed(c legacyRoleFake) roleAPI { return listedRoles{c} }

// GetAccountAuthorizationDetails renders the fixture's roles as one listing
// page. The boundary comes from the fixture's GetRole; a GetRole that fails
// lists the boundary without an ARN, the listing's own form of "unread".
func (l listedRoles) GetAccountAuthorizationDetails(ctx context.Context, _ *iam.GetAccountAuthorizationDetailsInput, _ ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	out := &iam.GetAccountAuthorizationDetailsOutput{}
	for marker := (*string)(nil); ; {
		page, err := l.ListRoles(ctx, &iam.ListRolesInput{Marker: marker})
		if err != nil {
			return nil, err
		}
		for _, r := range page.Roles {
			d := iamtypes.RoleDetail{
				Arn: r.Arn, RoleName: r.RoleName, Path: r.Path, CreateDate: r.CreateDate,
				AssumeRolePolicyDocument: r.AssumeRolePolicyDocument, RoleLastUsed: r.RoleLastUsed,
			}
			att, err := l.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{RoleName: r.RoleName})
			if err != nil {
				return nil, err
			}
			d.AttachedManagedPolicies = att.AttachedPolicies
			inl, err := l.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: r.RoleName})
			if err != nil {
				return nil, err
			}
			for _, name := range inl.PolicyNames {
				gp, err := l.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: r.RoleName, PolicyName: &name})
				if err != nil {
					return nil, err
				}
				d.RolePolicyList = append(d.RolePolicyList, iamtypes.PolicyDetail{PolicyName: awssdk.String(name), PolicyDocument: gp.PolicyDocument})
			}
			switch gr, err := l.GetRole(ctx, &iam.GetRoleInput{RoleName: r.RoleName}); {
			case err != nil || gr == nil || gr.Role == nil:
				d.PermissionsBoundary = &iamtypes.AttachedPermissionsBoundary{}
			default:
				d.PermissionsBoundary = gr.Role.PermissionsBoundary
			}
			out.RoleDetailList = append(out.RoleDetailList, d)
		}
		if !page.IsTruncated {
			return out, nil
		}
		marker = page.Marker
	}
}

// listingIAM serves roles straight from authorization listing pages and
// counts the per-role calls the collector still makes.
type listingIAM struct {
	fakeIAM
	pages   []*iam.GetAccountAuthorizationDetailsOutput
	pageErr map[int]error
	filters [][]iamtypes.EntityType
	opts    []func(*iam.Options)

	mu             sync.Mutex
	getRole        []string
	getPolicy      []string
	inFlight, peak int
	hold           time.Duration
}

func (l *listingIAM) GetAccountAuthorizationDetails(_ context.Context, in *iam.GetAccountAuthorizationDetailsInput, opts ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := len(l.filters)
	l.filters = append(l.filters, in.Filter)
	l.opts = opts
	if err := l.pageErr[i]; err != nil {
		return nil, err
	}
	return l.pages[i], nil
}

func (l *listingIAM) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	l.mu.Lock()
	l.getRole = append(l.getRole, awssdk.ToString(in.RoleName))
	l.inFlight++
	l.peak = max(l.peak, l.inFlight)
	l.mu.Unlock()
	time.Sleep(l.hold)
	l.mu.Lock()
	l.inFlight--
	l.mu.Unlock()
	return &iam.GetRoleOutput{Role: &iamtypes.Role{}}, nil
}

func (l *listingIAM) GetPolicy(ctx context.Context, in *iam.GetPolicyInput, o ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	l.mu.Lock()
	l.getPolicy = append(l.getPolicy, awssdk.ToString(in.PolicyArn))
	l.mu.Unlock()
	return l.fakeIAM.GetPolicy(ctx, in, o...)
}

const (
	awsAdminARN       = "arn:aws:iam::aws:policy/AdministratorAccess"
	customerARN       = "arn:aws:iam::1:policy/team-read"
	customerDoc       = `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
	listedBoundaryARN = "arn:aws:iam::1:policy/team-boundary"
)

func listedRole(name string, attached ...string) iamtypes.RoleDetail {
	r := iamtypes.RoleDetail{
		RoleName: awssdk.String(name), Arn: awssdk.String("arn:aws:iam::1:role/" + name), Path: awssdk.String("/"),
		AssumeRolePolicyDocument: awssdk.String(url.QueryEscape(`{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"ec2.amazonaws.com"}}]}`)),
	}
	for _, arn := range attached {
		r.AttachedManagedPolicies = append(r.AttachedManagedPolicies, iamtypes.AttachedPolicy{PolicyArn: awssdk.String(arn), PolicyName: awssdk.String(policyNameFromARN(arn))})
	}
	return r
}

func customerPolicyDetail(arn, doc string) iamtypes.ManagedPolicyDetail {
	return iamtypes.ManagedPolicyDetail{Arn: awssdk.String(arn), PolicyVersionList: []iamtypes.PolicyVersion{
		{IsDefaultVersion: false, Document: awssdk.String(url.QueryEscape(`{"Statement":[]}`))},
		{IsDefaultVersion: true, Document: awssdk.String(url.QueryEscape(doc))},
	}}
}

func roleByName(t *testing.T, assets []asset.Asset, name string) asset.Asset {
	t.Helper()
	for _, a := range assets {
		if a.Type == "iam_role" && a.Name == name {
			return a
		}
	}
	t.Fatalf("role %s not emitted", name)
	return asset.Asset{}
}

// The roles, their policies and boundaries come from the paginated listing; a
// role is described on its own only for a last-used date its row lacks, and a
// managed document only when the listing did not carry it, once per policy.
func TestCollectRoles_ReadsTheAuthorizationListing(t *testing.T) {
	now := time.Now()
	used := now.Add(-72 * time.Hour)
	inline := listedRole("inline-role")
	inline.RolePolicyList = []iamtypes.PolicyDetail{{PolicyName: awssdk.String("inline-s3"), PolicyDocument: awssdk.String(url.QueryEscape(customerDoc))}}
	bounded := listedRole("bounded-role", awsAdminARN)
	bounded.PermissionsBoundary = &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: awssdk.String(listedBoundaryARN)}
	usedRole := listedRole("used-role", customerARN, awsAdminARN)
	usedRole.RoleLastUsed = &iamtypes.RoleLastUsed{LastUsedDate: &used}
	c := &listingIAM{pages: []*iam.GetAccountAuthorizationDetailsOutput{
		{RoleDetailList: []iamtypes.RoleDetail{inline, bounded}, Policies: []iamtypes.ManagedPolicyDetail{customerPolicyDetail(customerARN, customerDoc)}, IsTruncated: true, Marker: awssdk.String("p2")},
		{RoleDetailList: []iamtypes.RoleDetail{usedRole}, Policies: []iamtypes.ManagedPolicyDetail{customerPolicyDetail(listedBoundaryARN, customerDoc)}},
	}}

	assets, edges, err := collectRoles(t.Context(), c, newManagedPolicyCache(c), "1", now)
	require.NoError(t, err)

	require.Len(t, c.filters, 2, "both pages read")
	require.ElementsMatch(t, []iamtypes.EntityType{iamtypes.EntityTypeRole, iamtypes.EntityTypeLocalManagedPolicy}, c.filters[0])
	require.Equal(t, slowReadTimeout, windowOf(t, c.opts), "listing pages carry every document: the long read window")
	require.ElementsMatch(t, []string{"inline-role", "bounded-role"}, c.getRole, "used-role's listed date needs no GetRole")
	require.Equal(t, []string{awsAdminARN}, c.getPolicy, "listed customer documents are not fetched; the AWS-managed one once")

	inl := roleByName(t, assets, "inline-role")
	docs := decodePolicies(t, inl.Metadata["policies"])
	require.Equal(t, "inline-s3", docs[0].Name)
	require.JSONEq(t, customerDoc, docs[0].Document)
	require.Equal(t, "true", inl.Metadata["permission_boundary_complete"], "no boundary on the row is an observed absence")
	require.Equal(t, roleNeverUsed, inl.Metadata["last_used_days"], "GetRole answered with no date")

	b := roleByName(t, assets, "bounded-role")
	require.Equal(t, listedBoundaryARN, b.Metadata["permission_boundary_arn"])
	require.Equal(t, "true", b.Metadata["permission_boundary_complete"])
	require.NotContains(t, b.Metadata, "admin", "the listed boundary caps AdministratorAccess")

	u := roleByName(t, assets, "used-role")
	require.Equal(t, "3", u.Metadata["last_used_days"])
	require.Equal(t, "true", u.Metadata["admin"])
	docs = decodePolicies(t, u.Metadata["policies"])
	require.JSONEq(t, customerDoc, docs[0].Document, "the customer document came from the listing")

	require.Len(t, edges, 3, "one has_policy edge per attachment")
	var order []string
	for _, a := range assets {
		if a.Type == "iam_role" {
			order = append(order, a.Name)
		}
	}
	require.Equal(t, []string{"inline-role", "bounded-role", "used-role"}, order, "listing order kept through the fan-out")
}

// A page that fails fails the whole read: a short role list would read as
// roles that no longer exist.
func TestCollectRoles_ListingPageErrorFailsTheRead(t *testing.T) {
	c := &listingIAM{
		pages:   []*iam.GetAccountAuthorizationDetailsOutput{{RoleDetailList: []iamtypes.RoleDetail{listedRole("a")}, IsTruncated: true, Marker: awssdk.String("p2")}, nil},
		pageErr: map[int]error{1: apiErr{code: "Throttling"}},
	}
	assets, edges, err := collectRoles(t.Context(), c, newManagedPolicyCache(c), "1", time.Now())
	require.Error(t, err)
	require.Nil(t, assets)
	require.Nil(t, edges)
}

// An inline policy listed without its document is unread, so the role's set
// is incomplete and not published as its whole grant.
func TestCollectRoles_InlineWithoutDocumentIsIncomplete(t *testing.T) {
	r := listedRole("r")
	r.RolePolicyList = []iamtypes.PolicyDetail{{PolicyName: awssdk.String("unread")}}
	c := &listingIAM{pages: []*iam.GetAccountAuthorizationDetailsOutput{{RoleDetailList: []iamtypes.RoleDetail{r}}}}
	assets, _, err := collectRoles(t.Context(), c, newManagedPolicyCache(c), "1", time.Now())
	require.NoError(t, err)
	require.NotContains(t, roleByName(t, assets, "r").Metadata, "policies")
}

// The per-role reads fan out, bounded: thousands of roles must not cost one
// sequential round trip each, nor flood IAM.
func TestCollectRoles_PerRoleReadsAreBounded(t *testing.T) {
	var roles []iamtypes.RoleDetail
	for i := range 40 {
		roles = append(roles, listedRole(fmt.Sprintf("r%02d", i)))
	}
	c := &listingIAM{pages: []*iam.GetAccountAuthorizationDetailsOutput{{RoleDetailList: roles}}, hold: 5 * time.Millisecond}
	assets, _, err := collectRoles(t.Context(), c, newManagedPolicyCache(c), "1", time.Now())
	require.NoError(t, err)
	require.Len(t, assets, 40)
	require.Len(t, c.getRole, 40)
	require.Greater(t, c.peak, 1, "GetRole calls run concurrently")
	require.LessOrEqual(t, c.peak, iamConcurrency)
}

// IAM is throttled per account and the reads fan out: the client must slow
// down adaptively, must not let an ambient AWS_MAX_ATTEMPTS cut its attempts,
// and counts every throttled retry for the timing line.
func TestIAMRetryer_AdaptiveAndCountsThrottles(t *testing.T) {
	var throttles atomic.Int64
	o := iam.Options{RetryMaxAttempts: 3}
	iamRetryer(&throttles)(&o)
	require.Zero(t, o.RetryMaxAttempts)
	tc, ok := o.Retryer.(throttleCounter)
	require.True(t, ok)
	require.IsType(t, &retry.AdaptiveMode{}, tc.RetryerV2)
	require.Equal(t, 10, o.Retryer.MaxAttempts())

	_, _ = o.Retryer.RetryDelay(1, apiErr{code: "Throttling"})
	_, _ = o.Retryer.RetryDelay(1, errors.New("connection reset"))
	require.Equal(t, int64(1), throttles.Load())
}

// Users fan out as roles do, and keep the listing's order.
func TestCollectUsers_KeepsListingOrder(t *testing.T) {
	c := &manyUsersIAM{n: 25}
	users, _, err := collectUsers(t.Context(), c, newManagedPolicyCache(c), "1", time.Now())
	require.NoError(t, err)
	require.Len(t, users, 25)
	for i, u := range users {
		require.Equal(t, fmt.Sprintf("u%02d", i), u.Name)
		require.Contains(t, u.Metadata, "policies")
	}
}

type manyUsersIAM struct {
	fakeIAM
	n int
}

func (m *manyUsersIAM) ListUsers(_ context.Context, in *iam.ListUsersInput, _ ...func(*iam.Options)) (*iam.ListUsersOutput, error) {
	// Two pages, so the listing is read in full before the fan-out.
	from, to := 0, m.n/2
	if in.Marker != nil {
		from, to = m.n/2, m.n
	}
	out := &iam.ListUsersOutput{IsTruncated: in.Marker == nil, Marker: awssdk.String("p2")}
	for i := from; i < to; i++ {
		name := fmt.Sprintf("u%02d", i)
		out.Users = append(out.Users, iamtypes.User{UserName: awssdk.String(name), Arn: awssdk.String("arn:aws:iam::1:user/" + name)})
	}
	return out, nil
}
