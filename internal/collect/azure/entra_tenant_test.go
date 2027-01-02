package azure

import (
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type jwtCred struct{ token string }

func (c jwtCred) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: c.token, ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func jwtWith(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(claims)) + ".sig"
}

func TestTenantSettingsKey_PerTenantAndApp(t *testing.T) {
	ctx := context.Background()
	id, err := resolveAppID(ctx, jwtCred{token: jwtWith(`{"appid":"wi-app"}`)}, map[string]string{"client_id": "sp-app"})
	require.NoError(t, err)
	require.Equal(t, "sp-app", id, "the configured client_id wins")
	id, err = resolveAppID(ctx, jwtCred{token: jwtWith(`{"appid":"wi-app","tid":"t"}`)}, map[string]string{})
	require.NoError(t, err)
	require.Equal(t, "wi-app", id, "ambient credentials: the token's appid")
	id, err = resolveAppID(ctx, jwtCred{token: jwtWith(`{"azp":"v2-app"}`)}, nil)
	require.NoError(t, err)
	require.Equal(t, "v2-app", id)
	_, err = resolveAppID(ctx, jwtCred{token: "not-a-jwt"}, nil)
	require.Error(t, err, "no app identity: no tenant asset rather than a shared, contended one")

	key := tenantSettingsKey("Tenant-1", "App-A")
	require.Equal(t, "azure-tenant:tenant-1:app-a", key)
	require.NotEqual(t, key, tenantSettingsKey("tenant-1", "app-b"), "connectors on different apps (different consent) never share an asset")

	a := newSettingsAsset().tenantAsset(key, "tenant-1", time.Now())
	require.Equal(t, key, a.ID)
	require.Equal(t, key, a.AccountID, "the account is the tenant+app key, so a purge can remove exactly this asset")
}

func TestTenantCache(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	graph, transport := fakeGraph(map[string]fakeResponse{"/v1.0/test": {body: `{"ok":true}`}})
	c := New()
	c.tenantCache.now = func() time.Time { return now }
	c.tenantCache.fetch = func(_ context.Context, _ azcore.TokenCredential, cfg map[string]string, _ string, _ time.Time) (asset.Asset, entraFacts, bool, error) {
		n := calls.Add(1)
		var response map[string]any
		if err := graph.getJSON(ctx, "/test", nil, &response); err != nil {
			return asset.Asset{}, entraFacts{}, false, err
		}
		if n == 1 {
			close(started)
			<-release
		}
		return asset.Asset{Metadata: map[string]string{"key": "value"}}, entraFacts{disabledUsers: map[string]string{"user": "name"}}, true, nil
	}
	cfg := map[string]string{"tenant_id": "tenant", "client_id": "app"}
	var wg sync.WaitGroup
	wg.Add(2)
	results := make([]asset.Asset, 2)
	for i := range 2 {
		go func(i int) {
			defer wg.Done()
			a, _, err := c.cachedTenant(ctx, nil, cfg, "sub", now)
			if err != nil {
				t.Error(err)
			}
			results[i] = a
		}(i)
	}
	<-started
	close(release)
	wg.Wait()
	require.EqualValues(t, 1, calls.Load())
	require.Len(t, transport.seen, 1)
	results[0].Metadata["key"] = "changed"
	a, facts, err := c.cachedTenant(ctx, nil, cfg, "sub", now.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, "value", a.Metadata["key"])
	require.Equal(t, now.Add(time.Minute), a.LastSeen)
	facts.disabledUsers["user"] = "changed"
	_, facts, err = c.cachedTenant(ctx, nil, cfg, "sub", now)
	require.NoError(t, err)
	require.Equal(t, "name", facts.disabledUsers["user"])
	for _, other := range []map[string]string{{"tenant_id": "tenant", "client_id": "app2"}, {"tenant_id": "tenant2", "client_id": "app"}} {
		_, _, err := c.cachedTenant(ctx, nil, other, "sub", now)
		require.NoError(t, err)
	}
	require.EqualValues(t, 3, calls.Load())
	now = now.Add(tenantCacheTTL)
	_, _, err = c.cachedTenant(ctx, nil, cfg, "sub", now)
	require.NoError(t, err)
	require.EqualValues(t, 4, calls.Load())
}

func TestTenantCacheDoesNotKeepErrorsOrIncompleteReads(t *testing.T) {
	c := &Collector{}
	var calls int
	c.tenantCache.fetch = func(_ context.Context, _ azcore.TokenCredential, _ map[string]string, _ string, _ time.Time) (asset.Asset, entraFacts, bool, error) {
		calls++
		if calls == 1 {
			return asset.Asset{}, entraFacts{}, false, errors.New("failed")
		}
		if calls == 2 {
			return asset.Asset{}, entraFacts{}, false, nil
		}
		return asset.Asset{}, entraFacts{}, true, nil
	}
	cfg := map[string]string{"tenant_id": "t", "client_id": "a"}
	_, _, err := c.cachedTenant(context.Background(), nil, cfg, "s", time.Now())
	require.Error(t, err)
	for range 3 {
		_, _, err = c.cachedTenant(context.Background(), nil, cfg, "s", time.Now())
		require.NoError(t, err)
	}
	require.Equal(t, 3, calls)
}

func TestTenantGraphResponseValidation(t *testing.T) {
	for _, tc := range []struct {
		path, body string
		ok         bool
	}{
		{"/v1.0/subscribedSkus", `{"value":[]}`, true},
		{"/v1.0/subscribedSkus", `{"value":null}`, false},
		{"/v1.0/subscribedSkus", `{"value":["bad"]}`, false},
		{"/v1.0/subscribedSkus", `{"value":[],"@odata.nextLink":"https://outside.example/v1.0/subscribedSkus"}`, false},
		{"/v1.0/policies/identitySecurityDefaultsEnforcementPolicy", `{"isEnabled":"bad"}`, false},
		{"/v1.0/policies/identitySecurityDefaultsEnforcementPolicy", `{"isEnabled":true}`, true},
	} {
		require.Equal(t, tc.ok, validTenantGraphResponse(tc.path, []byte(tc.body)), tc.body)
	}
}

func TestTenantReadCheck_CachesStable403SkipsTransient(t *testing.T) {
	require.False(t, isTransientTenantReadErr(&azcore.ResponseError{StatusCode: 403}))
	require.False(t, isTransientTenantReadErr(&azcore.ResponseError{StatusCode: 404}))
	require.True(t, isTransientTenantReadErr(&azcore.ResponseError{StatusCode: 429}))
	require.True(t, isTransientTenantReadErr(&azcore.ResponseError{StatusCode: 503}))
	require.True(t, isTransientTenantReadErr(errors.New("network reset")))
}
