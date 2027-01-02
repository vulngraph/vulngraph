package azure

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armsubscriptions"
	"github.com/stretchr/testify/require"
)

type orgPager struct {
	pages []armsubscriptions.ClientListResponse
	fail  bool
}

func (p *orgPager) More() bool { return len(p.pages) > 0 || p.fail }
func (p *orgPager) NextPage(context.Context) (armsubscriptions.ClientListResponse, error) {
	if len(p.pages) == 0 {
		p.fail = false
		return armsubscriptions.ClientListResponse{}, errors.New("page failed")
	}
	v := p.pages[0]
	p.pages = p.pages[1:]
	return v, nil
}
func orgSub(id, tenant string) *armsubscriptions.Subscription {
	state := armsubscriptions.SubscriptionStateEnabled
	return &armsubscriptions.Subscription{SubscriptionID: &id, TenantID: &tenant, State: &state}
}
func orgRow(typ, name, parent string) descendant {
	d := descendant{Type: typ, Name: name}
	d.Properties.Parent.ID = "/providers/Microsoft.Management/managementGroups/" + parent
	return d
}
func orgFake(subs []*armsubscriptions.Subscription, rows []descendant) *Org {
	return &Org{
		credential: func(context.Context, map[string]string) (azcore.TokenCredential, error) { return jwtCred{}, nil },
		pager: func(azcore.TokenCredential) (subscriptionPager, error) {
			return &orgPager{pages: []armsubscriptions.ClientListResponse{{SubscriptionListResult: armsubscriptions.SubscriptionListResult{Value: subs}}}}, nil
		},
		descendants: func(context.Context, azcore.TokenCredential, string) ([]descendant, error) { return rows, nil },
		probe:       func(context.Context, azcore.TokenCredential, string) error { return nil },
	}
}
func TestOrgListTenantAndHierarchy(t *testing.T) {
	rows := []descendant{orgRow("Microsoft.Management/managementGroups", "child", "root"), orgRow("Microsoft.Management/managementGroups/subscriptions", "sub1", "child"), orgRow("Microsoft.Management/managementGroups/subscriptions", "sub2", "root")}
	org := orgFake([]*armsubscriptions.Subscription{orgSub("sub1", "TENANT"), orgSub("sub2", "other"), orgSub("sub3", "tenant")}, rows)
	cfg := map[string]string{"tenant_id": "tenant", "management_group_id": "root"}
	subs, err := org.ListSubscriptions(context.Background(), cfg, false)
	require.NoError(t, err)
	require.Len(t, subs, 1)
	require.Equal(t, "sub1", subs[0].ID)
	require.True(t, subs[0].MGPathKnown)
	require.Equal(t, []string{"root", "child"}, subs[0].MGPath)
	org.descendants = func(context.Context, azcore.TokenCredential, string) ([]descendant, error) {
		return nil, errors.New("hierarchy failed")
	}
	_, err = org.ListSubscriptions(context.Background(), cfg, false)
	require.ErrorContains(t, err, "hierarchy failed")
}
func TestOrgPagingAndHierarchyFailClosed(t *testing.T) {
	org := orgFake([]*armsubscriptions.Subscription{orgSub("one", "t")}, nil)
	org.pager = func(azcore.TokenCredential) (subscriptionPager, error) {
		return &orgPager{pages: []armsubscriptions.ClientListResponse{{SubscriptionListResult: armsubscriptions.SubscriptionListResult{Value: []*armsubscriptions.Subscription{orgSub("one", "t")}}}}, fail: true}, nil
	}
	subs, err := org.ListSubscriptions(context.Background(), map[string]string{"tenant_id": "t"}, false)
	require.ErrorContains(t, err, "page failed")
	require.Nil(t, subs)
	_, err = managementPaths("root", []descendant{orgRow("Microsoft.Management/managementGroups/subscriptions", "one", "missing")})
	require.ErrorContains(t, err, "missing parent")
}
func TestOrgConnectionSample(t *testing.T) {
	var subs []*armsubscriptions.Subscription
	for i := 11; i >= 0; i-- {
		subs = append(subs, orgSub(fmt.Sprintf("sub%02d", i), "t"))
	}
	org := orgFake(subs, nil)
	org.probe = func(_ context.Context, _ azcore.TokenCredential, id string) error {
		if id == "sub00" {
			return &azcore.ResponseError{StatusCode: 403}
		}
		return nil
	}
	report := org.Test(context.Background(), map[string]string{"tenant_id": "t", "client_id": "a"})
	require.True(t, report.HubOK)
	require.True(t, report.ListOK)
	require.Equal(t, 12, report.AccountCount)
	require.Len(t, report.Members, 10)
	require.Equal(t, "sub00", report.Members[0].AccountID)
	require.Equal(t, CauseReadsDenied, report.Members[0].Cause)
	require.Equal(t, "sub09", report.Members[9].AccountID)
}
