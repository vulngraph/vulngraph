package main

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	collectazure "github.com/vulngraph/vulngraph/internal/collect/azure"
	collectgcp "github.com/vulngraph/vulngraph/internal/collect/gcp"
)

type gcpOrgDiscoverer struct{ org *collectgcp.Org }

func newGCPOrgDiscoverer() gcpOrgDiscoverer { return gcpOrgDiscoverer{org: collectgcp.NewOrg()} }

func (d gcpOrgDiscoverer) ListAccounts(ctx context.Context, cfg map[string]string, _ bool) ([]connector.DiscoveredAccount, error) {
	projects, err := d.org.ListProjects(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("gcpOrgDiscoverer: %w", err)
	}
	out := make([]connector.DiscoveredAccount, len(projects))
	for i, p := range projects {
		out[i] = connector.DiscoveredAccount{ID: p.ID, Name: p.Name, State: p.State, OUPath: p.FolderPath, OUPathKnown: p.FolderPathKnown}
	}
	return out, nil
}

func (d gcpOrgDiscoverer) Test(ctx context.Context, cfg map[string]string) connector.OrgTestReport {
	r := d.org.Test(ctx, cfg)
	out := connector.OrgTestReport{HubOK: r.HubOK, HubIdentity: r.HubIdentity, HubError: r.HubError, ListRan: r.ListRan, ListOK: r.ListOK, AccountCount: r.AccountCount, ListError: r.ListError, Members: make([]connector.MemberCheck, len(r.Members))}
	for i, m := range r.Members {
		out.Members[i] = connector.MemberCheck(m)
	}
	return out
}

type azureTenantDiscoverer struct{ org *collectazure.Org }

func newAzureTenantDiscoverer() azureTenantDiscoverer {
	return azureTenantDiscoverer{org: collectazure.NewOrg()}
}

func (d azureTenantDiscoverer) ListAccounts(ctx context.Context, cfg map[string]string, withHierarchy bool) ([]connector.DiscoveredAccount, error) {
	subs, err := d.org.ListSubscriptions(ctx, cfg, withHierarchy)
	if err != nil {
		return nil, fmt.Errorf("azureTenantDiscoverer: %w", err)
	}
	out := make([]connector.DiscoveredAccount, len(subs))
	for i, s := range subs {
		out[i] = connector.DiscoveredAccount{ID: s.ID, Name: s.Name, State: s.State, OUPath: s.MGPath, OUPathKnown: s.MGPathKnown}
	}
	return out, nil
}

func (d azureTenantDiscoverer) Test(ctx context.Context, cfg map[string]string) connector.OrgTestReport {
	r := d.org.Test(ctx, cfg)
	out := connector.OrgTestReport{HubOK: r.HubOK, HubIdentity: r.HubIdentity, HubError: r.HubError, ListRan: r.ListRan, ListOK: r.ListOK, AccountCount: r.AccountCount, ListError: r.ListError, Members: make([]connector.MemberCheck, len(r.Members))}
	for i, m := range r.Members {
		out.Members[i] = connector.MemberCheck(m)
	}
	return out
}
