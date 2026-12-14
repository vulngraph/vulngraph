package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// Registry images become container_image assets so the image-vulnerability
// sweep scans them whether or not a workload runs them yet; the digest keys
// the same node as a running image (collect.ImageAssetID). The bounds are a
// safety valve on API calls and scan load: a registry's newest acrImagesPerRepo
// tags per repository, at most acrReposPerRegistry repositories, and
// acrImagesPerSubscription images in all.
const (
	acrAPIVersion            = "2023-07-01"
	acrImagesPerRepo         = 10
	acrReposPerRegistry      = 100
	acrImagesPerSubscription = 500
	acrTimeout               = 30 * time.Second
	acrMaxBody               = 4 << 20
	armScope                 = "https://management.azure.com/.default"
)

// acrLoginServer matches a public Azure Container Registry login server. The
// value comes from the ARM response, and a bearer token is sent to it, so
// anything else (another host, a port, a path) is refused.
var acrLoginServer = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?\.azurecr\.(io|us|cn)$`)

// acrRepoName is the OCI repository name grammar; the name is placed in a URL
// path, so anything else is refused.
var acrRepoName = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$`)

// IsACRLoginServer reports whether host is an Azure Container Registry login
// server.
func IsACRLoginServer(host string) bool { return acrLoginServer.MatchString(host) }

type acrRegistry struct {
	ID         string                `json:"id"`
	Name       string                `json:"name"`
	Location   string                `json:"location"`
	SKU        struct{ Name string } `json:"sku"`
	Properties struct {
		LoginServer          string `json:"loginServer"`
		AdminUserEnabled     *bool  `json:"adminUserEnabled"`
		PublicNetworkAccess  string `json:"publicNetworkAccess"`
		AnonymousPullEnabled *bool  `json:"anonymousPullEnabled"`
	} `json:"properties"`
}

// acrTag is one tag of a repository with the manifest digest it points at.
type acrTag struct {
	Name, Digest, UpdatedAt string
}

// acrImageAPI is the data-plane slice the image listing needs.
type acrImageAPI interface {
	// Repositories returns up to limit repository names and whether more exist.
	Repositories(ctx context.Context, loginServer string, limit int) (names []string, more bool, err error)
	// Tags returns the newest limit tags of a repository.
	Tags(ctx context.Context, loginServer, repo string, limit int) ([]acrTag, error)
}

// collectACR lists the subscription's container registries with their access
// posture, and the newest images of every registry it can read. A registry
// whose images cannot be listed is recorded (images_listed) beside what was
// read, never treated as empty.
func collectACR(ctx context.Context, cred azcore.TokenCredential, tenantID, subscriptionID string, now time.Time) ([]asset.Asset, error) {
	rc, err := newARMRestClient(cred, readOnlyARM())
	if err != nil {
		return nil, fmt.Errorf("collectACR: %w", err)
	}
	regs, err := listAll[acrRegistry](ctx, rc, "/subscriptions/"+subscriptionID+"/providers/Microsoft.ContainerRegistry/registries?api-version="+acrAPIVersion, nil)
	if err != nil {
		if isUnregisteredProvider(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("collectACR: %w", err)
	}
	api := newACRClient(cred, tenantID, safenet.New(acrTimeout))
	return acrAssets(ctx, regs, api, subscriptionID, now)
}

func acrAssets(ctx context.Context, regs []acrRegistry, api acrImageAPI, subscriptionID string, now time.Time) ([]asset.Asset, error) {
	var assets []asset.Asset
	images := 0
	for _, r := range regs {
		if r.ID == "" {
			return nil, errors.New("acrAssets: registry missing identity")
		}
		a := asset.Asset{
			ID: r.ID, Name: r.Name, Type: "azure_container_registry",
			Provider: asset.ProviderAzure, Region: r.Location, AccountID: subscriptionID,
			Domain:       r.Properties.LoginServer,
			Metadata:     acrMetadata(r),
			DiscoveredAt: now, LastSeen: now,
		}
		var imgs []asset.Asset
		switch {
		case !IsACRLoginServer(r.Properties.LoginServer):
			a.Metadata["images_listed"] = "unreadable"
		case strings.EqualFold(r.Properties.PublicNetworkAccess, "Disabled"):
			a.Metadata["images_listed"] = "unreachable"
		default:
			var state string
			imgs, state = acrImages(ctx, api, r, subscriptionID, now, &images)
			a.Metadata["images_listed"] = state
		}
		assets = append(assets, a)
		assets = append(assets, imgs...)
	}
	return assets, nil
}

// acrMetadata records an unreported setting as absent: the registry's posture
// is unknown then, never "off".
func acrMetadata(r acrRegistry) map[string]string {
	m := map[string]string{"login_server": r.Properties.LoginServer, "sku": r.SKU.Name}
	if r.Properties.AdminUserEnabled != nil {
		m["admin_user_enabled"] = boolStr(*r.Properties.AdminUserEnabled)
	}
	if r.Properties.AnonymousPullEnabled != nil {
		m["anonymous_pull_enabled"] = boolStr(*r.Properties.AnonymousPullEnabled)
	}
	if r.Properties.PublicNetworkAccess != "" {
		m["public_network_access"] = strings.ToLower(r.Properties.PublicNetworkAccess)
	}
	return m
}

// acrImages returns the registry's images and how complete the listing is:
// "complete", "partial" (a bound was reached or a repository could not be
// read) or "unreadable" (the registry itself could not be listed).
func acrImages(ctx context.Context, api acrImageAPI, r acrRegistry, subscriptionID string, now time.Time, total *int) ([]asset.Asset, string) {
	login := r.Properties.LoginServer
	repos, more, err := api.Repositories(ctx, login, acrReposPerRegistry)
	if err != nil {
		return nil, "unreadable"
	}
	state := "complete"
	if more {
		state = "partial"
	}
	var out []asset.Asset
	for _, repo := range repos {
		if *total >= acrImagesPerSubscription {
			return out, "partial"
		}
		tags, err := api.Tags(ctx, login, repo, acrImagesPerRepo)
		if err != nil {
			state = "partial"
			continue
		}
		sort.SliceStable(tags, func(i, j int) bool { return tags[i].UpdatedAt > tags[j].UpdatedAt })
		seen := map[string]bool{}
		for _, t := range tags {
			if !strings.HasPrefix(t.Digest, "sha256:") || seen[t.Digest] {
				continue
			}
			seen[t.Digest] = true
			ref := login + "/" + repo
			if t.Name != "" {
				ref += ":" + t.Name
			}
			a := collect.ImageAsset(collect.RunningImage{Ref: ref, Digest: t.Digest}, asset.ProviderAzure, r.Location, subscriptionID, now)
			a.Metadata["in_registry"] = "true"
			if t.UpdatedAt != "" {
				a.Metadata["pushed_at"] = t.UpdatedAt
			}
			out = append(out, a)
			*total++
		}
	}
	return out, state
}

// acrClient is the registry data plane (the Docker v2 token flow plus the ACR
// catalog and tag endpoints). A bearer token for the registry is minted from
// the connector's ARM token; nothing is cached beyond one call.
type acrClient struct {
	cred   azcore.TokenCredential
	tenant string
	http   *http.Client
	base   func(loginServer string) string
}

func newACRClient(cred azcore.TokenCredential, tenant string, c *http.Client) *acrClient {
	return &acrClient{cred: cred, tenant: tenant, http: c, base: func(h string) string { return "https://" + h }}
}

// ACRRefreshToken exchanges the connector's Azure credential for a registry
// refresh token, which authenticates image pulls as the identity-token
// password. It is valid for about three hours.
func ACRRefreshToken(ctx context.Context, cfg map[string]string, loginServer string) (string, time.Time, error) {
	if !IsACRLoginServer(loginServer) {
		return "", time.Time{}, fmt.Errorf("ACRRefreshToken: %q is not an Azure Container Registry host", loginServer)
	}
	cred, err := credential(ctx, cfg)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("ACRRefreshToken: %w", err)
	}
	c := newACRClient(cred, cfg["tenant_id"], safenet.New(acrTimeout))
	tok, err := c.refreshToken(ctx, loginServer)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("ACRRefreshToken: %w", err)
	}
	return tok, time.Now().Add(3 * time.Hour), nil
}

func (c *acrClient) refreshToken(ctx context.Context, login string) (string, error) {
	if c.tenant == "" {
		return "", errors.New("the connector has no tenant_id, which the registry token exchange needs")
	}
	aad, err := c.cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{armScope}})
	if err != nil {
		return "", fmt.Errorf("azure token: %w", err)
	}
	var out struct {
		RefreshToken string `json:"refresh_token"`
	}
	err = c.postForm(ctx, c.base(login)+"/oauth2/exchange", url.Values{
		"grant_type": {"access_token"}, "service": {login}, "tenant": {c.tenant}, "access_token": {aad.Token},
	}, &out)
	if err != nil || out.RefreshToken == "" {
		return "", fmt.Errorf("token exchange with %s: %w", login, errOrEmpty(err))
	}
	return out.RefreshToken, nil
}

func errOrEmpty(err error) error {
	if err != nil {
		return err
	}
	return errors.New("no refresh token returned")
}

func (c *acrClient) accessToken(ctx context.Context, login, scope string) (string, error) {
	refresh, err := c.refreshToken(ctx, login)
	if err != nil {
		return "", err
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	err = c.postForm(ctx, c.base(login)+"/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "service": {login}, "scope": {scope}, "refresh_token": {refresh},
	}, &out)
	if err != nil || out.AccessToken == "" {
		return "", fmt.Errorf("access token from %s: %w", login, errOrEmpty(err))
	}
	return out.AccessToken, nil
}

func (c *acrClient) postForm(ctx context.Context, target string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("postForm: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.do(req, out, nil)
}

func (c *acrClient) get(ctx context.Context, target, token string, out any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("get: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	var h http.Header
	return h, c.do(req, out, &h)
}

func (c *acrClient) do(req *http.Request, out any, hdr *http.Header) error {
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", req.URL.Host, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", req.URL.Host, resp.Status)
	}
	if hdr != nil {
		*hdr = resp.Header
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, acrMaxBody)).Decode(out); err != nil {
		return fmt.Errorf("%s: decode: %w", req.URL.Host, err)
	}
	return nil
}

func (c *acrClient) Repositories(ctx context.Context, login string, limit int) ([]string, bool, error) {
	tok, err := c.accessToken(ctx, login, "registry:catalog:*")
	if err != nil {
		return nil, false, fmt.Errorf("Repositories: %w", err)
	}
	var page struct {
		Repositories []string `json:"repositories"`
	}
	h, err := c.get(ctx, fmt.Sprintf("%s/acr/v1/_catalog?n=%d", c.base(login), limit), tok, &page)
	if err != nil {
		return nil, false, fmt.Errorf("Repositories: %w", err)
	}
	return page.Repositories, h.Get("Link") != "", nil
}

func (c *acrClient) Tags(ctx context.Context, login, repo string, limit int) ([]acrTag, error) {
	if !acrRepoName.MatchString(repo) {
		return nil, fmt.Errorf("Tags: %q is not a repository name", repo)
	}
	tok, err := c.accessToken(ctx, login, "repository:"+repo+":metadata_read")
	if err != nil {
		return nil, fmt.Errorf("Tags: %w", err)
	}
	var page struct {
		Tags []struct {
			Name       string `json:"name"`
			Digest     string `json:"digest"`
			UpdateTime string `json:"lastUpdateTime"`
		} `json:"tags"`
	}
	if _, err := c.get(ctx, fmt.Sprintf("%s/acr/v1/%s/_tags?orderby=timedesc&n=%d", c.base(login), repo, limit), tok, &page); err != nil {
		return nil, fmt.Errorf("Tags %s: %w", repo, err)
	}
	out := make([]acrTag, 0, len(page.Tags))
	for _, t := range page.Tags {
		out = append(out, acrTag{Name: t.Name, Digest: t.Digest, UpdatedAt: t.UpdateTime})
	}
	return out, nil
}
