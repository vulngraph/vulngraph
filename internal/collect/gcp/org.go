package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	crm "google.golang.org/api/cloudresourcemanager/v1"
	crmv2 "google.golang.org/api/cloudresourcemanager/v2"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// OrgProject is a project and its root-to-parent hierarchy within the listed scope.
type OrgProject struct {
	ID, Name, Number, State string
	FolderPath              []string
	FolderPathKnown         bool
}

// OrgTestReport reports each stage of an organization connection test.
type OrgTestReport struct {
	HubOK                 bool
	HubIdentity, HubError string
	ListRan, ListOK       bool
	AccountCount          int
	ListError             string
	Members               []MemberCheck
}

// MemberCheck reports read access to one project.
type MemberCheck struct {
	AccountID     string
	OK            bool
	Cause, Detail string
}

type orgRM interface {
	listProjects(context.Context, string, string) (*crm.ListProjectsResponse, error)
}
type orgFolders interface {
	listFolders(context.Context, string, string) (*crmv2.ListFoldersResponse, error)
}
type orgProbe interface {
	getProject(context.Context, string) error
	getPolicy(context.Context, string) error
}

// Org lists projects and tests read access across an organization or folder.
type Org struct {
	newRM      func(context.Context, []option.ClientOption) (orgRM, error)
	newFolders func(context.Context, []option.ClientOption) (orgFolders, error)
	newProbe   func(context.Context, []option.ClientOption) (orgProbe, error)
	tokenCheck func(context.Context, map[string]string) error
}

// NewOrg returns an organization client using the GCP APIs.
func NewOrg() *Org {
	return &Org{
		newRM: func(ctx context.Context, opts []option.ClientOption) (orgRM, error) {
			s, err := crm.NewService(ctx, opts...)
			if err != nil {
				return nil, fmt.Errorf("newRM: %w", err)
			}
			return orgRMClient{s}, nil
		},
		newFolders: func(ctx context.Context, opts []option.ClientOption) (orgFolders, error) {
			s, err := crmv2.NewService(ctx, opts...)
			if err != nil {
				return nil, fmt.Errorf("newFolders: %w", err)
			}
			return orgFolderClient{s}, nil
		},
		newProbe: func(ctx context.Context, opts []option.ClientOption) (orgProbe, error) {
			s, err := crm.NewService(ctx, opts...)
			if err != nil {
				return nil, fmt.Errorf("newProbe: %w", err)
			}
			return orgProbeClient{s}, nil
		},
		tokenCheck: func(ctx context.Context, cfg map[string]string) error {
			ts, err := TokenSource(ctx, cfg)
			if err != nil {
				return fmt.Errorf("tokenCheck: %w", err)
			}
			tok, err := ts.Token()
			if err != nil {
				return fmt.Errorf("tokenCheck: token exchange or impersonation: %w", err)
			}
			if tok == nil || !tok.Valid() {
				return fmt.Errorf("tokenCheck: empty or expired token")
			}
			return nil
		},
	}
}

type orgRMClient struct{ svc *crm.Service }

func (c orgRMClient) listProjects(ctx context.Context, parent, token string) (*crm.ListProjectsResponse, error) {
	parts := strings.SplitN(parent, "/", 2)
	kind := "folder"
	if parts[0] == "organizations" {
		kind = "organization"
	}
	page, err := c.svc.Projects.List().Filter("parent.type:" + kind + " parent.id:" + parts[1]).PageToken(token).Context(ctx).Do()
	if err != nil {
		return nil, fmt.Errorf("listProjects %s: %w", parent, err)
	}
	return page, nil
}

type orgFolderClient struct{ svc *crmv2.Service }

func (c orgFolderClient) listFolders(ctx context.Context, parent, token string) (*crmv2.ListFoldersResponse, error) {
	page, err := c.svc.Folders.List().Parent(parent).PageToken(token).Context(ctx).Do()
	if err != nil {
		return nil, fmt.Errorf("listFolders %s: %w", parent, err)
	}
	return page, nil
}

type orgProbeClient struct{ svc *crm.Service }

func (c orgProbeClient) getProject(ctx context.Context, id string) error {
	_, err := c.svc.Projects.Get(id).Context(ctx).Do()
	if err != nil {
		return fmt.Errorf("getProject: %w", err)
	}
	return nil
}
func (c orgProbeClient) getPolicy(ctx context.Context, id string) error {
	_, err := c.svc.Projects.GetIamPolicy(id, &crm.GetIamPolicyRequest{}).Context(ctx).Do()
	if err != nil {
		return fmt.Errorf("getPolicy: %w", err)
	}
	return nil
}

var orgParentPattern = regexp.MustCompile(`^(organizations|folders)/[0-9]+$`)
var folderNamePattern = regexp.MustCompile(`^folders/[0-9]+$`)

// ListProjects enumerates every page under parent. Any error invalidates the
// entire result so a partial enumeration cannot be interpreted as deletions.
func (o *Org) ListProjects(ctx context.Context, cfg map[string]string) ([]OrgProject, error) {
	parent := cfg["parent"]
	if !orgParentPattern.MatchString(parent) {
		return nil, fmt.Errorf("ListProjects: parent must be organizations/<digits> or folders/<digits>")
	}
	opts, err := ClientOptions(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("ListProjects: %w", err)
	}
	rm, err := o.newRM(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("ListProjects: %w", err)
	}
	folders, err := o.newFolders(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("ListProjects: %w", err)
	}
	type node struct {
		parent string
		path   []string
	}
	queue := []node{{parent, []string{parent}}}
	visited := map[string]bool{parent: true}
	projects := []OrgProject{}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		seenTokens := map[string]bool{}
		for token := ""; ; {
			page, err := rm.listProjects(ctx, n.parent, token)
			if err != nil {
				return nil, fmt.Errorf("ListProjects: %w", err)
			}
			if page == nil {
				return nil, fmt.Errorf("ListProjects: nil project page for %s", n.parent)
			}
			for _, p := range page.Projects {
				if p == nil || p.ProjectId == "" {
					return nil, fmt.Errorf("ListProjects: missing project ID under %s", n.parent)
				}
				number := ""
				if p.ProjectNumber != 0 {
					number = strconv.FormatInt(p.ProjectNumber, 10)
				}
				projects = append(projects, OrgProject{ID: p.ProjectId, Name: p.Name, Number: number, State: p.LifecycleState, FolderPath: append([]string(nil), n.path...), FolderPathKnown: true})
			}
			if page.NextPageToken == "" {
				break
			}
			if seenTokens[page.NextPageToken] {
				return nil, fmt.Errorf("ListProjects: repeated project page token under %s", n.parent)
			}
			seenTokens[page.NextPageToken] = true
			token = page.NextPageToken
		}
		seenTokens = map[string]bool{}
		for token := ""; ; {
			page, err := folders.listFolders(ctx, n.parent, token)
			if err != nil {
				return nil, fmt.Errorf("ListProjects: %w", err)
			}
			if page == nil {
				return nil, fmt.Errorf("ListProjects: nil folder page for %s", n.parent)
			}
			for _, f := range page.Folders {
				if f == nil || !folderNamePattern.MatchString(f.Name) {
					return nil, fmt.Errorf("ListProjects: invalid folder under %s", n.parent)
				}
				if visited[f.Name] {
					return nil, fmt.Errorf("ListProjects: repeated folder %s", f.Name)
				}
				if len(n.path) >= 21 {
					return nil, fmt.Errorf("ListProjects: folder depth exceeds 20 at %s", f.Name)
				}
				visited[f.Name] = true
				path := append(append([]string(nil), n.path...), f.Name)
				queue = append(queue, node{f.Name, path})
			}
			if page.NextPageToken == "" {
				break
			}
			if seenTokens[page.NextPageToken] {
				return nil, fmt.Errorf("ListProjects: repeated folder page token under %s", n.parent)
			}
			seenTokens[page.NextPageToken] = true
			token = page.NextPageToken
		}
	}
	return projects, nil
}

// Test checks authentication, project discovery, and read access to a sample.
func (o *Org) Test(ctx context.Context, cfg map[string]string) OrgTestReport {
	var result OrgTestReport
	if err := o.tokenCheck(ctx, cfg); err != nil {
		result.HubError = fmt.Sprintf("authentication failed: %v", err)
		return result
	}
	result.HubOK = true
	result.HubIdentity = cfg["impersonate_service_account"]
	if result.HubIdentity == "" && cfg["auth_mode"] == "service_account_json" {
		var key struct {
			Email string `json:"client_email"`
		}
		_ = json.Unmarshal([]byte(cfg["service_account_json"]), &key)
		result.HubIdentity = key.Email
	}
	if result.HubIdentity == "" {
		result.HubIdentity = "ambient ADC"
	}
	result.ListRan = true
	projects, err := o.ListProjects(ctx, cfg)
	if err != nil {
		result.ListError = err.Error()
		return result
	}
	result.ListOK, result.AccountCount = true, len(projects)
	ids := []string{}
	for _, p := range projects {
		if p.State == "ACTIVE" {
			ids = append(ids, p.ID)
		}
	}
	sort.Strings(ids)
	if len(ids) > 10 {
		ids = ids[:10]
	}
	if len(ids) == 0 {
		return result
	}
	opts, err := ClientOptions(ctx, cfg)
	if err != nil {
		for _, id := range ids {
			result.Members = append(result.Members, MemberCheck{AccountID: id, Cause: "error", Detail: err.Error()})
		}
		return result
	}
	probe, err := o.newProbe(ctx, opts)
	if err != nil {
		for _, id := range ids {
			result.Members = append(result.Members, MemberCheck{AccountID: id, Cause: "error", Detail: err.Error()})
		}
		return result
	}
	for _, id := range ids {
		err := probe.getProject(ctx, id)
		if err == nil {
			err = probe.getPolicy(ctx, id)
		}
		check := MemberCheck{AccountID: id, OK: err == nil, Cause: "ok"}
		if err != nil {
			check.Cause, check.Detail = "error", err.Error()
			var apiErr *googleapi.Error
			if errors.As(err, &apiErr) {
				switch apiErr.Code {
				case 401, 403:
					check.Cause = "reads_denied"
				case 429:
					check.Cause = "throttled"
				}
				for _, item := range apiErr.Errors {
					switch item.Reason {
					case "rateLimitExceeded", "userRateLimitExceeded", "quotaExceeded", "RESOURCE_EXHAUSTED":
						check.Cause = "throttled"
					}
				}
			}
		}
		result.Members = append(result.Members, check)
	}
	return result
}
