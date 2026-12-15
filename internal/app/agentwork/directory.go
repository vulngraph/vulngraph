package agentwork

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/agentidentity"
	"github.com/vulngraph/vulngraph/internal/app/apikey"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/mcpauth"
)

// The narrow views of the other domains' services that Sources reads.
type (
	ConnectorSource interface {
		Get(ctx context.Context, id string) (connector.Connector, error)
		OrgAccounts(ctx context.Context, orgID string) ([]connector.OrgAccount, error)
	}
	FindingSource interface {
		ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
	}
	KeySource interface {
		List(ctx context.Context, userID string) ([]apikey.APIKey, error)
	}
	IdentitySource interface {
		List(ctx context.Context) ([]agentidentity.Identity, error)
	}
	GrantSource interface {
		ListGrants(ctx context.Context, all bool) ([]mcpauth.Grant, error)
	}
)

// Sources is the Directory over the connector, finding, API key, agent
// identity and MCP OAuth services. KeySvc, IdentitySvc and GrantSvc may be nil
// where that credential kind is off.
type Sources struct {
	ConnectorSvc ConnectorSource
	FindingSvc   FindingSource
	KeySvc       KeySource
	IdentitySvc  IdentitySource
	GrantSvc     GrantSource
}

// Connectors reads each distinct connector once. The account label is the
// org's name for the account when the connector is an org child, else the
// account id the executor changes.
func (d Sources) Connectors(ctx context.Context, ids []string) (map[string]ConnectorInfo, error) {
	out := make(map[string]ConnectorInfo, len(ids))
	orgs := map[string]map[string]string{} // org id -> child connector id -> account name
	var errs []error
	for _, id := range ids {
		c, err := d.ConnectorSvc.Get(ctx, id)
		if err != nil {
			errs = append(errs, fmt.Errorf("connector %s: %w", id, err))
			continue
		}
		accountID := executor.ExecutionAccount(c)
		label := accountID
		if orgID := c.Config[connector.ChildKeyOrgConnectorID]; orgID != "" {
			names, ok := orgs[orgID]
			if !ok {
				names = d.orgAccountNames(ctx, orgID)
				orgs[orgID] = names
			}
			if n := names[c.ID]; n != "" {
				label = n
			}
		}
		out[id] = ConnectorInfo{Name: c.Name, AccountID: accountID, AccountLabel: label}
	}
	return out, errors.Join(errs...)
}

// orgAccountNames maps an org's child connectors to their account names. An
// org that cannot be read leaves the account id as the label.
func (d Sources) orgAccountNames(ctx context.Context, orgID string) map[string]string {
	accounts, err := d.ConnectorSvc.OrgAccounts(ctx, orgID)
	names := make(map[string]string, len(accounts))
	if err != nil {
		return names
	}
	for _, a := range accounts {
		if a.ChildConnectorID != "" {
			names[a.ChildConnectorID] = a.Name
		}
	}
	return names
}

func (d Sources) Findings(ctx context.Context, ids []string) (map[string]FindingInfo, error) {
	out := make(map[string]FindingInfo, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	fs, err := d.FindingSvc.ByIDs(ctx, ids)
	if err != nil {
		return out, fmt.Errorf("Findings: %w", err)
	}
	for _, f := range fs {
		if f.Title != "" {
			out[f.ID] = FindingInfo{Title: f.Title, Severity: string(f.Severity)}
		}
	}
	return out, nil
}

// AgentNames resolves a key's name per distinct owner, every identity's name
// in one read, and an OAuth grant's client name in one read.
func (d Sources) AgentNames(ctx context.Context, refs []AgentRef) (map[string]string, error) {
	out := map[string]string{}
	var errs []error
	u, _ := auth.UserFromContext(ctx)
	admin := u.Role == auth.RoleAdmin
	keyOwners := map[string]bool{}
	var wantIdentity, wantGrant bool
	for _, r := range refs {
		kind, _, _ := strings.Cut(r.Ref, ":")
		switch kind {
		case "key":
			// A key's name is its owner's to see; only an admin reads others'.
			if admin || r.OwnerID == u.ID {
				keyOwners[r.OwnerID] = true
			}
		case "identity":
			wantIdentity = admin
		case "oauth":
			wantGrant = true
		}
	}
	for owner := range keyOwners {
		if d.KeySvc == nil || owner == "" {
			continue
		}
		keys, err := d.KeySvc.List(ctx, owner)
		if err != nil {
			errs = append(errs, fmt.Errorf("keys of %s: %w", owner, err))
		}
		for _, k := range keys {
			setName(out, "key:"+k.ID, k.Name)
		}
	}
	if wantIdentity && d.IdentitySvc != nil {
		ids, err := d.IdentitySvc.List(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("identities: %w", err))
		}
		for _, i := range ids {
			setName(out, "identity:"+i.ID, i.Name)
		}
	}
	if wantGrant && d.GrantSvc != nil {
		grants, err := d.GrantSvc.ListGrants(ctx, admin)
		if err != nil {
			errs = append(errs, fmt.Errorf("grants: %w", err))
		}
		for _, g := range grants {
			setName(out, "oauth:"+g.ID, g.ClientName)
		}
	}
	return out, errors.Join(errs...)
}

func setName(m map[string]string, ref, name string) {
	if name != "" {
		m[ref] = name
	}
}
