package azure

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeACR struct {
	repos   []string
	more    bool
	repoErr error
	tags    map[string][]acrTag
	tagErr  map[string]error
}

func (f *fakeACR) Repositories(context.Context, string, int) ([]string, bool, error) {
	return f.repos, f.more, f.repoErr
}

func (f *fakeACR) Tags(_ context.Context, _, repo string, _ int) ([]acrTag, error) {
	return f.tags[repo], f.tagErr[repo]
}

func reg(login, public string) acrRegistry {
	r := acrRegistry{ID: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/" + strings.Split(login, ".")[0], Name: strings.Split(login, ".")[0], Location: "westeurope"}
	r.Properties.LoginServer = login
	r.Properties.PublicNetworkAccess = public
	return r
}

func TestACRAssets_ListsImagesByDigest(t *testing.T) {
	api := &fakeACR{repos: []string{"team/app"}, tags: map[string][]acrTag{"team/app": {
		{Name: "v1", Digest: "sha256:" + strings.Repeat("a", 64), UpdatedAt: "2026-01-01T00:00:00Z"},
		{Name: "latest", Digest: "sha256:" + strings.Repeat("b", 64), UpdatedAt: "2026-02-01T00:00:00Z"},
		{Name: "alias", Digest: "sha256:" + strings.Repeat("b", 64), UpdatedAt: "2026-01-15T00:00:00Z"},
		{Name: "bad", Digest: "not-a-digest"},
	}}}
	r := reg("contoso.azurecr.io", "Enabled")
	got, err := acrAssets(t.Context(), []acrRegistry{r}, api, "s", time.Unix(0, 0))
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, "azure_container_registry", got[0].Type)
	assert.Equal(t, "complete", got[0].Metadata["images_listed"])
	assert.Equal(t, "contoso.azurecr.io", got[0].Metadata["login_server"])
	assert.Equal(t, "container_image", got[1].Type)
	assert.Equal(t, "contoso.azurecr.io/team/app:latest", got[1].Metadata["image_ref"])
	assert.Equal(t, "true", got[1].Metadata["in_registry"])
	assert.Equal(t, "contoso.azurecr.io/team/app:v1", got[2].Metadata["image_ref"])
}

func TestACRAssets_UnknownIsNeverClean(t *testing.T) {
	tests := []struct {
		name string
		reg  acrRegistry
		api  *fakeACR
		want string
	}{
		{"catalog unreadable", reg("a1.azurecr.io", "Enabled"), &fakeACR{repoErr: errors.New("403")}, "unreadable"},
		{"private network", reg("a2.azurecr.io", "Disabled"), &fakeACR{}, "unreachable"},
		{"foreign login server", reg("evil.example.com", "Enabled"), &fakeACR{}, "unreadable"},
		{"more repositories than the bound", reg("a3.azurecr.io", "Enabled"), &fakeACR{more: true}, "partial"},
		{"one repository unreadable", reg("a4.azurecr.io", "Enabled"), &fakeACR{repos: []string{"x"}, tagErr: map[string]error{"x": errors.New("boom")}}, "partial"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := acrAssets(t.Context(), []acrRegistry{tc.reg}, tc.api, "s", time.Unix(0, 0))
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, tc.want, got[0].Metadata["images_listed"])
		})
	}
}

func TestACRMetadata_AbsentSettingsStayAbsent(t *testing.T) {
	m := acrMetadata(acrRegistry{})
	assert.NotContains(t, m, "admin_user_enabled")
	assert.NotContains(t, m, "anonymous_pull_enabled")
	assert.NotContains(t, m, "public_network_access")
	yes, no := true, false
	r := acrRegistry{}
	r.Properties.AdminUserEnabled, r.Properties.AnonymousPullEnabled = &yes, &no
	m = acrMetadata(r)
	assert.Equal(t, "true", m["admin_user_enabled"])
	assert.Equal(t, "false", m["anonymous_pull_enabled"])
}

func TestIsACRLoginServer(t *testing.T) {
	for host, want := range map[string]bool{
		"contoso.azurecr.io": true, "my-reg.azurecr.us": true, "x.azurecr.cn": true,
		"azurecr.io": false, "contoso.azurecr.io:443": false, "contoso.azurecr.io.evil.com": false,
		"evil.com/contoso.azurecr.io": false, "": false, "-a.azurecr.io": false,
	} {
		assert.Equal(t, want, IsACRLoginServer(host), host)
	}
}

type staticCred struct{}

func (staticCred) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "aad-token", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func TestACRClient_TokenFlowAndListing(t *testing.T) {
	var exchanged bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/exchange":
			require.NoError(t, r.ParseForm())
			assert.Equal(t, "aad-token", r.PostForm.Get("access_token"))
			assert.Equal(t, "tenant-1", r.PostForm.Get("tenant"))
			exchanged = true
			_ = json.NewEncoder(w).Encode(map[string]string{"refresh_token": "refresh"})
		case "/oauth2/token":
			require.NoError(t, r.ParseForm())
			assert.Equal(t, "refresh", r.PostForm.Get("refresh_token"))
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "acc:" + r.PostForm.Get("scope")})
		case "/acr/v1/_catalog":
			assert.Equal(t, "Bearer acc:registry:catalog:*", r.Header.Get("Authorization"))
			w.Header().Set("Link", `</acr/v1/_catalog?last=x>; rel="next"`)
			_ = json.NewEncoder(w).Encode(map[string]any{"repositories": []string{"team/app"}})
		case "/acr/v1/team/app/_tags":
			assert.Equal(t, "Bearer acc:repository:team/app:metadata_read", r.Header.Get("Authorization"))
			_ = json.NewEncoder(w).Encode(map[string]any{"tags": []map[string]string{{"name": "v1", "digest": "sha256:" + strings.Repeat("c", 64), "lastUpdateTime": "2026-03-01T00:00:00Z"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := newACRClient(staticCred{}, "tenant-1", srv.Client())
	c.base = func(string) string { return srv.URL }

	repos, more, err := c.Repositories(t.Context(), "contoso.azurecr.io", 100)
	require.NoError(t, err)
	assert.True(t, exchanged)
	assert.Equal(t, []string{"team/app"}, repos)
	assert.True(t, more, "a Link header means the catalog has more pages")

	tags, err := c.Tags(t.Context(), "contoso.azurecr.io", "team/app", 10)
	require.NoError(t, err)
	require.Len(t, tags, 1)
	assert.Equal(t, "v1", tags[0].Name)

	_, err = c.Tags(t.Context(), "contoso.azurecr.io", "../../etc", 10)
	require.Error(t, err)
}

func TestACRClient_ErrorsAreNotEmptyLists(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/exchange" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	c := newACRClient(staticCred{}, "tenant-1", srv.Client())
	c.base = func(string) string { return srv.URL }
	_, _, err := c.Repositories(t.Context(), "contoso.azurecr.io", 10)
	require.Error(t, err)

	c = newACRClient(staticCred{}, "", srv.Client())
	_, _, err = c.Repositories(t.Context(), "contoso.azurecr.io", 10)
	require.ErrorContains(t, err, "tenant_id")
}

func TestACRRefreshToken_RefusesForeignHost(t *testing.T) {
	_, _, err := ACRRefreshToken(t.Context(), map[string]string{}, "evil.example.com")
	require.Error(t, err)
}
