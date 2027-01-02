package gcp

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	crm "google.golang.org/api/cloudresourcemanager/v1"
	crmv2 "google.golang.org/api/cloudresourcemanager/v2"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

type fakeOrgRM struct {
	pages  map[string]*crm.ListProjectsResponse
	errKey string
}

func (f fakeOrgRM) listProjects(_ context.Context, parent, token string) (*crm.ListProjectsResponse, error) {
	key := parent + ":" + token
	if key == f.errKey {
		return nil, errors.New("project page failed")
	}
	if p := f.pages[key]; p != nil {
		return p, nil
	}
	return &crm.ListProjectsResponse{}, nil
}

type fakeOrgFolders struct {
	pages  map[string]*crmv2.ListFoldersResponse
	errKey string
}

func (f fakeOrgFolders) listFolders(_ context.Context, parent, token string) (*crmv2.ListFoldersResponse, error) {
	key := parent + ":" + token
	if key == f.errKey {
		return nil, errors.New("folder page failed")
	}
	if p := f.pages[key]; p != nil {
		return p, nil
	}
	return &crmv2.ListFoldersResponse{}, nil
}

type fakeOrgProbe struct{ calls *[]string }

func (f fakeOrgProbe) getProject(_ context.Context, id string) error {
	*f.calls = append(*f.calls, "get:"+id)
	if id == "b" {
		return &googleapi.Error{Code: 403}
	}
	if id == "p01" {
		return &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "rateLimitExceeded"}}}
	}
	return nil
}
func (f fakeOrgProbe) getPolicy(_ context.Context, id string) error {
	*f.calls = append(*f.calls, "policy:"+id)
	return nil
}
func fakeOrg(rm fakeOrgRM, folders fakeOrgFolders, calls *[]string) *Org {
	return &Org{newRM: func(context.Context, []option.ClientOption) (orgRM, error) { return rm, nil }, newFolders: func(context.Context, []option.ClientOption) (orgFolders, error) { return folders, nil }, newProbe: func(context.Context, []option.ClientOption) (orgProbe, error) { return fakeOrgProbe{calls}, nil }, tokenCheck: func(context.Context, map[string]string) error { return nil }}
}
func TestOrgListProjects(t *testing.T) {
	rm := fakeOrgRM{pages: map[string]*crm.ListProjectsResponse{
		"organizations/1:":     {Projects: []*crm.Project{{ProjectId: "a", ProjectNumber: 10, LifecycleState: "ACTIVE"}}, NextPageToken: "next"},
		"organizations/1:next": {Projects: []*crm.Project{{ProjectId: "b", LifecycleState: "ACTIVE"}}},
		"folders/2:":           {Projects: []*crm.Project{{ProjectId: "c", LifecycleState: "DELETE_REQUESTED"}}},
	}}
	folders := fakeOrgFolders{pages: map[string]*crmv2.ListFoldersResponse{"organizations/1:": {Folders: []*crmv2.Folder{{Name: "folders/2"}}}}}
	var calls []string
	o := fakeOrg(rm, folders, &calls)
	projects, err := o.ListProjects(t.Context(), map[string]string{"parent": "organizations/1"})
	require.NoError(t, err)
	require.Len(t, projects, 3)
	require.Equal(t, "10", projects[0].Number)
	require.Equal(t, []string{"organizations/1", "folders/2"}, projects[2].FolderPath)
	require.True(t, projects[2].FolderPathKnown)
	report := o.Test(t.Context(), map[string]string{"parent": "organizations/1"})
	require.True(t, report.HubOK)
	require.True(t, report.ListOK)
	require.Equal(t, 3, report.AccountCount)
	require.Equal(t, []string{"get:a", "policy:a", "get:b"}, calls)
	require.Equal(t, "reads_denied", report.Members[1].Cause)
	for _, fail := range []string{"project", "folder", "cycle", "token"} {
		t.Run(fail, func(t *testing.T) {
			r, f := rm, folders
			switch fail {
			case "project":
				r.errKey = "organizations/1:next"
			case "folder":
				f.errKey = "folders/2:"
			case "cycle":
				f.pages = map[string]*crmv2.ListFoldersResponse{"organizations/1:": {Folders: []*crmv2.Folder{{Name: "folders/2"}}}, "folders/2:": {Folders: []*crmv2.Folder{{Name: "folders/2"}}}}
			case "token":
				r.pages = map[string]*crm.ListProjectsResponse{"organizations/1:": {NextPageToken: "x"}, "organizations/1:x": {NextPageToken: "x"}}
			}
			got, err := fakeOrg(r, f, &calls).ListProjects(t.Context(), map[string]string{"parent": "organizations/1"})
			require.Error(t, err)
			require.Nil(t, got)
		})
	}
}
func TestOrgSampleBounded(t *testing.T) {
	var projects []*crm.Project
	for i := 15; i >= 0; i-- {
		projects = append(projects, &crm.Project{ProjectId: fmt.Sprintf("p%02d", i), LifecycleState: "ACTIVE"})
	}
	var calls []string
	o := fakeOrg(fakeOrgRM{pages: map[string]*crm.ListProjectsResponse{"folders/1:": {Projects: projects}}}, fakeOrgFolders{}, &calls)
	r := o.Test(t.Context(), map[string]string{"parent": "folders/1"})
	require.Len(t, r.Members, 10)
	require.Equal(t, "p00", r.Members[0].AccountID)
	require.Equal(t, "throttled", r.Members[1].Cause)
	require.Equal(t, "p09", r.Members[9].AccountID)
}
