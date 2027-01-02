package azure

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/v2"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armsubscriptions"
)

// OrgSubscription is an Azure subscription and its known management-group path.
type OrgSubscription struct {
	ID, Name, State, TenantID string
	MGPath                    []string
	MGPathKnown               bool
}

// OrgTestReport records each step of an organization connection test.
type OrgTestReport struct {
	HubOK                 bool
	HubIdentity, HubError string
	ListRan, ListOK       bool
	AccountCount          int
	ListError             string
	Members               []MemberCheck
}

// MemberCheck records a read-only probe of one subscription.
type MemberCheck struct {
	AccountID     string
	OK            bool
	Cause, Detail string
}

const (
	CauseOK          = "ok"
	CauseReadsDenied = "reads_denied"
	CauseThrottled   = "throttled"
	CauseError       = "error"
)

type subscriptionPager interface {
	More() bool
	NextPage(context.Context) (armsubscriptions.ClientListResponse, error)
}

type descendant struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Properties struct {
		Parent struct {
			ID string `json:"id"`
		} `json:"parent"`
	} `json:"properties"`
}

// Org has replaceable factories for the three Azure read surfaces.
type Org struct {
	credential  func(context.Context, map[string]string) (azcore.TokenCredential, error)
	pager       func(azcore.TokenCredential) (subscriptionPager, error)
	descendants func(context.Context, azcore.TokenCredential, string) ([]descendant, error)
	probe       func(context.Context, azcore.TokenCredential, string) error
}

// NewOrg constructs a read-only Azure organization client.
func NewOrg() *Org {
	return &Org{
		credential: Credential,
		pager: func(cred azcore.TokenCredential) (subscriptionPager, error) {
			c, err := armsubscriptions.NewClient(cred, readOnlyARM())
			if err != nil {
				return nil, fmt.Errorf("subscription pager: %w", err)
			}
			return c.NewListPager(nil), nil
		},
		descendants: func(ctx context.Context, cred azcore.TokenCredential, id string) ([]descendant, error) {
			c, err := newARMRestClient(cred, readOnlyARM())
			if err != nil {
				return nil, fmt.Errorf("descendants: %w", err)
			}
			v, err := listAll[descendant](ctx, c, "/providers/Microsoft.Management/managementGroups/"+url.PathEscape(id)+"/descendants?api-version=2021-04-01", nil)
			if err != nil {
				return nil, fmt.Errorf("descendants: %w", err)
			}
			return v, nil
		},
		probe: func(ctx context.Context, cred azcore.TokenCredential, id string) error {
			subs, err := armsubscriptions.NewClient(cred, readOnlyARM())
			if err != nil {
				return fmt.Errorf("probe: %w", err)
			}
			if _, err := subs.Get(ctx, id, nil); err != nil {
				return fmt.Errorf("probe subscription: %w", err)
			}
			groups, err := armresources.NewResourceGroupsClient(id, cred, readOnlyARM())
			if err != nil {
				return fmt.Errorf("probe: %w", err)
			}
			pager := groups.NewListPager(nil)
			if pager.More() {
				if _, err := pager.NextPage(ctx); err != nil {
					return fmt.Errorf("probe resource groups: %w", err)
				}
			}
			return nil
		},
	}
}

// ListSubscriptions fails closed on every incomplete page or hierarchy read.
func (o *Org) ListSubscriptions(ctx context.Context, cfg map[string]string, withHierarchy bool) ([]OrgSubscription, error) {
	cred, err := o.credential(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("ListSubscriptions: %w", err)
	}
	p, err := o.pager(cred)
	if err != nil {
		return nil, fmt.Errorf("ListSubscriptions: %w", err)
	}
	var subs []OrgSubscription
	pages := 0
	for p.More() {
		pages++
		if pages > maxRestPages {
			return nil, fmt.Errorf("ListSubscriptions: too many pages")
		}
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("ListSubscriptions: page: %w", err)
		}
		if page.Value == nil {
			return nil, fmt.Errorf("ListSubscriptions: missing value array")
		}
		for _, s := range page.Value {
			if s == nil || s.SubscriptionID == nil || *s.SubscriptionID == "" {
				return nil, fmt.Errorf("ListSubscriptions: subscription missing ID")
			}
			tenant := str(s.TenantID)
			if cfg["tenant_id"] != "" && tenant == "" {
				return nil, fmt.Errorf("ListSubscriptions: subscription %s missing tenant ID", *s.SubscriptionID)
			}
			if cfg["tenant_id"] != "" && !strings.EqualFold(tenant, cfg["tenant_id"]) {
				continue
			}
			state := ""
			if s.State != nil {
				state = string(*s.State)
			}
			subs = append(subs, OrgSubscription{ID: *s.SubscriptionID, Name: str(s.DisplayName), State: state, TenantID: tenant})
		}
	}
	root := cfg["management_group_id"]
	if root != "" || withHierarchy {
		if root == "" {
			root = cfg["tenant_id"]
		}
		if root == "" || root == "." || root == ".." || strings.ContainsAny(root, "/\\?#%") {
			return nil, fmt.Errorf("ListSubscriptions: a valid management group or tenant ID is required for hierarchy")
		}
		rows, err := o.descendants(ctx, cred, root)
		if err != nil {
			return nil, fmt.Errorf("ListSubscriptions: %w", err)
		}
		paths, err := managementPaths(root, rows)
		if err != nil {
			return nil, fmt.Errorf("ListSubscriptions: %w", err)
		}
		filtered := make([]OrgSubscription, 0, len(subs))
		for _, s := range subs {
			path, ok := paths[strings.ToLower(s.ID)]
			if !ok {
				if cfg["management_group_id"] != "" {
					continue
				}
				return nil, fmt.Errorf("ListSubscriptions: subscription %s has unknown management group path", s.ID)
			}
			s.MGPath, s.MGPathKnown = append([]string(nil), path...), true
			filtered = append(filtered, s)
		}
		subs = filtered
	}
	return subs, nil
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func managementPaths(root string, rows []descendant) (map[string][]string, error) {
	parents := map[string]string{}
	names := map[string]string{strings.ToLower(root): root}
	subscriptions := map[string]string{}
	for _, r := range rows {
		typ := strings.ToLower(r.Type)
		id := r.Name
		if id == "" {
			id = lastID(r.ID)
		}
		parent := lastID(r.Properties.Parent.ID)
		if id == "" || parent == "" {
			return nil, fmt.Errorf("managementPaths: descendant missing id or parent")
		}
		switch typ {
		case "microsoft.management/managementgroups":
			key := strings.ToLower(id)
			if _, exists := parents[key]; exists {
				return nil, fmt.Errorf("managementPaths: duplicate group %s", id)
			}
			names[key], parents[key] = id, strings.ToLower(parent)
		case "microsoft.management/managementgroups/subscriptions", "microsoft.resources/subscriptions", "/subscriptions":
			key := strings.ToLower(id)
			if _, exists := subscriptions[key]; exists {
				return nil, fmt.Errorf("managementPaths: duplicate subscription %s", id)
			}
			subscriptions[key] = strings.ToLower(parent)
		default:
			return nil, fmt.Errorf("managementPaths: unexpected descendant type %q", r.Type)
		}
	}
	out := make(map[string][]string, len(subscriptions))
	for sub, parent := range subscriptions {
		seen := map[string]bool{}
		var reversed []string
		for {
			if seen[parent] {
				return nil, fmt.Errorf("managementPaths: cycle at %s", parent)
			}
			seen[parent] = true
			name, ok := names[parent]
			if !ok {
				return nil, fmt.Errorf("managementPaths: missing parent %s", parent)
			}
			reversed = append(reversed, name)
			if strings.EqualFold(parent, root) {
				break
			}
			parent, ok = parents[parent]
			if !ok {
				return nil, fmt.Errorf("managementPaths: missing parent for %s", name)
			}
		}
		for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
			reversed[i], reversed[j] = reversed[j], reversed[i]
		}
		out[sub] = reversed
	}
	return out, nil
}
func lastID(s string) string {
	s = strings.TrimSuffix(s, "/")
	i := strings.LastIndexByte(s, '/')
	return s[i+1:]
}

// Test checks token acquisition, complete enumeration and a sample of reads.
func (o *Org) Test(ctx context.Context, cfg map[string]string) OrgTestReport {
	var r OrgTestReport
	cred, err := o.credential(ctx, cfg)
	if err != nil {
		r.HubError = fmt.Sprintf("credential setup failed: %v", err)
		return r
	}
	if _, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://management.azure.com/.default"}}); err != nil {
		r.HubError = fmt.Sprintf("%s: %v", classifyHubError(cfg, err), err)
		return r
	}
	app := cfg["client_id"]
	if app == "" {
		app = "ambient"
	}
	r.HubOK, r.HubIdentity = true, "tenant:"+cfg["tenant_id"]+" app:"+app
	r.ListRan = true
	subs, err := o.ListSubscriptions(ctx, cfg, cfg["management_group_id"] != "")
	if err != nil {
		r.ListError = err.Error()
		return r
	}
	r.ListOK, r.AccountCount = true, len(subs)
	var ids []string
	for _, s := range subs {
		if strings.EqualFold(s.State, "Enabled") {
			ids = append(ids, s.ID)
		}
	}
	sort.Strings(ids)
	if len(ids) > 10 {
		ids = ids[:10]
	}
	for _, id := range ids {
		c := MemberCheck{AccountID: id, OK: true, Cause: CauseOK}
		if err := o.probe(ctx, cred, id); err != nil {
			c.OK, c.Cause, c.Detail = false, CauseError, err.Error()
			switch statusCode(err) {
			case http.StatusUnauthorized, http.StatusForbidden:
				c.Cause = CauseReadsDenied
			case http.StatusTooManyRequests:
				c.Cause = CauseThrottled
			}
		}
		r.Members = append(r.Members, c)
	}
	return r
}

func classifyHubError(cfg map[string]string, err error) string {
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "aadsts7000222") || strings.Contains(message, "expired client secret"):
		return "client secret expired"
	case strings.Contains(message, "aadsts7000215"):
		return "client secret invalid"
	case strings.Contains(message, "aadsts700027"):
		return "certificate assertion rejected"
	case cfg["auth_mode"] == "workload_identity_oidc" || strings.Contains(message, "oidc assertion"):
		return "workload identity assertion or token acquisition failed"
	case cfg["auth_mode"] == "client_certificate" || cfg["client_certificate_pem"] != "":
		return "certificate authentication failed"
	case cfg["auth_mode"] == "client_secret" || cfg["client_secret"] != "":
		return "client secret authentication failed"
	default:
		return "ambient ARM token acquisition failed"
	}
}
