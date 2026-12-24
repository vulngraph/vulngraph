package finding

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeSourceGrouper struct {
	groups map[string]asset.SourceGroupLabel
	err    error
	asked  []string
}

func (f *fakeSourceGrouper) SourceGroupsByID(_ context.Context, ids []string) (map[string]asset.SourceGroupLabel, error) {
	f.asked = ids
	return f.groups, f.err
}

type sourceGroupPage struct {
	Items []struct {
		ID          string `json:"id"`
		SourceGroup *struct {
			Key   string `json:"key"`
			Label string `json:"label"`
		} `json:"source_group"`
	} `json:"items"`
	SourceGroupsKnown *bool `json:"source_groups_known"`
}

func listSourceGroups(t *testing.T, g SourceGrouper, query string) sourceGroupPage {
	t.Helper()
	now := time.Now()
	repo := &fakeRepo{stored: []Finding{
		{ID: "a", Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:deb/debian/openssl@3.5.6-1", CheckID: "CVE-2026-0001", DetectedAt: now},
		{ID: "b", Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:deb/debian/libssl3t64@3.5.6-1", CheckID: "CVE-2026-0001", DetectedAt: now},
		{ID: "c", Source: "cspm", ResourceType: "s3_bucket", ResourceID: "pkg:deb/debian/openssl@3.5.6-1", CheckID: "x", DetectedAt: now},
	}}
	svc := NewService(repo)
	if g != nil {
		svc.WithSourceGroups(g)
	}
	rec := httptest.NewRecorder()
	NewHandler(svc, nil).List(rec, httptest.NewRequest(http.MethodGet, "/api/findings"+query, nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var page sourceGroupPage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
	return page
}

// Binary siblings of one source package carry its source group, so the list
// can fold the findings of one CVE into one row; a non-package finding on the
// same id never does.
func TestListHandler_SourceGroupsMarkBinarySiblings(t *testing.T) {
	label := asset.SourceGroupLabel{Key: "Debian:13\x00openssl\x003.5.6-1", Label: "openssl 3.5.6-1"}
	g := &fakeSourceGrouper{groups: map[string]asset.SourceGroupLabel{
		"pkg:deb/debian/openssl@3.5.6-1":    label,
		"pkg:deb/debian/libssl3t64@3.5.6-1": label,
	}}
	page := listSourceGroups(t, g, "?source_groups=true")

	require.NotNil(t, page.SourceGroupsKnown)
	require.True(t, *page.SourceGroupsKnown)
	require.Len(t, page.Items, 3)
	for _, it := range page.Items[:2] {
		require.NotNil(t, it.SourceGroup, it.ID)
		require.Equal(t, "openssl 3.5.6-1", it.SourceGroup.Label)
	}
	require.Nil(t, page.Items[2].SourceGroup, "a cspm finding is not a binary package")
	require.Len(t, g.asked, 2, "only package findings' resources are looked up, once each")
}

// A failed read says so: the rows are listed ungrouped, never as distinct
// source packages that were checked.
func TestListHandler_SourceGroupsReadFailureIsUnknown(t *testing.T) {
	page := listSourceGroups(t, &fakeSourceGrouper{err: errors.New("timeout")}, "?source_groups=true")
	require.NotNil(t, page.SourceGroupsKnown)
	require.False(t, *page.SourceGroupsKnown)
	for _, it := range page.Items {
		require.Nil(t, it.SourceGroup)
	}

	unwired := listSourceGroups(t, nil, "?source_groups=true")
	require.False(t, *unwired.SourceGroupsKnown)
}

// Without the parameter the list does no lookup and says nothing about groups.
func TestListHandler_SourceGroupsOnlyWhenAsked(t *testing.T) {
	g := &fakeSourceGrouper{}
	page := listSourceGroups(t, g, "")
	require.Nil(t, page.SourceGroupsKnown)
	require.Nil(t, g.asked)
}
