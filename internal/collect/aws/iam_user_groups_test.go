package aws

import (
	"context"
	"errors"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/ciem"
)

// The default fake: every user is in no group.
func (fakeIAM) ListGroupsForUser(context.Context, *iam.ListGroupsForUserInput, ...func(*iam.Options)) (*iam.ListGroupsForUserOutput, error) {
	return &iam.ListGroupsForUserOutput{}, nil
}
func (fakeIAM) ListAttachedGroupPolicies(context.Context, *iam.ListAttachedGroupPoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedGroupPoliciesOutput, error) {
	return &iam.ListAttachedGroupPoliciesOutput{}, nil
}
func (fakeIAM) ListGroupPolicies(context.Context, *iam.ListGroupPoliciesInput, ...func(*iam.Options)) (*iam.ListGroupPoliciesOutput, error) {
	return &iam.ListGroupPoliciesOutput{}, nil
}
func (fakeIAM) GetGroupPolicy(context.Context, *iam.GetGroupPolicyInput, ...func(*iam.Options)) (*iam.GetGroupPolicyOutput, error) {
	return &iam.GetGroupPolicyOutput{}, nil
}

// groupedIAM puts every user in the "admins" group, which has
// AdministratorAccess attached (the fake's managed documents are Allow *:*)
// and an inline deny-billing policy.
type groupedIAM struct {
	fakeIAM
	listErr, inlineErr error
	attachedCalls      atomic.Int32
}

func (g *groupedIAM) ListGroupsForUser(context.Context, *iam.ListGroupsForUserInput, ...func(*iam.Options)) (*iam.ListGroupsForUserOutput, error) {
	if g.listErr != nil {
		return nil, g.listErr
	}
	return &iam.ListGroupsForUserOutput{Groups: []iamtypes.Group{{GroupName: awssdk.String("admins")}}}, nil
}
func (g *groupedIAM) ListAttachedGroupPolicies(context.Context, *iam.ListAttachedGroupPoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedGroupPoliciesOutput, error) {
	g.attachedCalls.Add(1)
	return &iam.ListAttachedGroupPoliciesOutput{AttachedPolicies: []iamtypes.AttachedPolicy{{
		PolicyName: awssdk.String("AdministratorAccess"), PolicyArn: awssdk.String("arn:aws:iam::aws:policy/AdministratorAccess"),
	}}}, nil
}
func (g *groupedIAM) ListGroupPolicies(context.Context, *iam.ListGroupPoliciesInput, ...func(*iam.Options)) (*iam.ListGroupPoliciesOutput, error) {
	return &iam.ListGroupPoliciesOutput{PolicyNames: []string{"deny-billing"}}, nil
}
func (g *groupedIAM) GetGroupPolicy(context.Context, *iam.GetGroupPolicyInput, ...func(*iam.Options)) (*iam.GetGroupPolicyOutput, error) {
	if g.inlineErr != nil {
		return nil, g.inlineErr
	}
	doc := url.QueryEscape(`{"Statement":[{"Effect":"Deny","Action":"aws-portal:*","Resource":"*"}]}`)
	return &iam.GetGroupPolicyOutput{PolicyDocument: awssdk.String(doc)}, nil
}

// A user's group policies are read into group_policies, apart from its own
// policies; any unread membership or group policy leaves them unread.
func TestCollectUsers_GroupPolicies(t *testing.T) {
	for _, tc := range []struct {
		name     string
		c        iamAPI
		complete string
		docs     []string // group policy names; nil when not published
	}{
		{"no groups", fakeIAM{}, "true", []string{}},
		{"admin through a group", &groupedIAM{}, "true", []string{"group admins: AdministratorAccess", "group admins: deny-billing"}},
		{"membership not read", &groupedIAM{listErr: errors.New("AccessDenied")}, "false", nil},
		{"a group policy not read", &groupedIAM{inlineErr: errors.New("Throttling")}, "false", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			users, _, err := collectUsers(context.Background(), tc.c, newManagedPolicyCache(tc.c), "1", time.Now())
			require.NoError(t, err)
			require.Len(t, users, 1)
			m := users[0].Metadata
			require.Equal(t, tc.complete, m[ciem.MetaGroupPoliciesComplete])
			require.Len(t, decodePolicies(t, m["policies"]), 1, "group policies never join the user's own policies")
			if tc.docs == nil {
				require.NotContains(t, m, ciem.MetaGroupPolicies, "a partial group read is not published as the user's group grants")
				return
			}
			var names []string
			for _, d := range decodePolicies(t, m[ciem.MetaGroupPolicies]) {
				names = append(names, d.Name)
			}
			if names == nil {
				names = []string{}
			}
			require.Equal(t, tc.docs, names)
		})
	}
}

// A group is read once per sweep however many of its users are listed.
func TestCollectUsers_GroupReadOncePerSweep(t *testing.T) {
	c := &twoUsersGrouped{}
	users, _, err := collectUsers(context.Background(), c, newManagedPolicyCache(c), "1", time.Now())
	require.NoError(t, err)
	require.Len(t, users, 2)
	require.EqualValues(t, 1, c.attachedCalls.Load())
}

type twoUsersGrouped struct{ groupedIAM }

func (*twoUsersGrouped) ListUsers(context.Context, *iam.ListUsersInput, ...func(*iam.Options)) (*iam.ListUsersOutput, error) {
	return &iam.ListUsersOutput{Users: []iamtypes.User{
		{UserName: awssdk.String("a"), Arn: awssdk.String("arn:aws:iam::1:user/a"), Path: awssdk.String("/")},
		{UserName: awssdk.String("b"), Arn: awssdk.String("arn:aws:iam::1:user/b"), Path: awssdk.String("/")},
	}}, nil
}
