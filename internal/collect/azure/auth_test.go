package azure

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/stretchr/testify/require"
)

func TestCredentialModes(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		cfg  map[string]string
		want string
	}{
		{map[string]string{"auth_mode": "nonsense"}, "nonsense"},
		{map[string]string{"auth_mode": "client_secret"}, "requires"},
		{map[string]string{"auth_mode": "client_certificate"}, "requires"},
		{map[string]string{"auth_mode": "workload_identity_oidc"}, "requires"},
		{map[string]string{"auth_mode": "client_certificate", "tenant_id": "tenant", "client_id": "app", "client_certificate_pem": "bad"}, "parse"},
	} {
		_, err := Credential(ctx, tc.cfg)
		require.ErrorContains(t, err, tc.want)
	}
	c, err := Credential(ctx, map[string]string{"tenant_id": "tenant", "client_id": "app", "client_secret": "secret"})
	require.NoError(t, err)
	require.IsType(t, &azidentity.ClientSecretCredential{}, c)
	c, err = Credential(ctx, map[string]string{"auth_mode": "workload_identity_oidc", "tenant_id": "tenant", "client_id": "app"})
	require.NoError(t, err)
	require.IsType(t, &azidentity.ClientAssertionCredential{}, c)
	c, err = Credential(ctx, map[string]string{"auth_mode": "ambient", "tenant_id": "tenant", "client_id": "app", "client_secret": "secret"})
	require.NoError(t, err)
	require.IsType(t, &azidentity.DefaultAzureCredential{}, c)
}

func TestOIDCAssertionReadsTokenEachTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	assertion := oidcAssertion(path)
	_, err := assertion(context.Background())
	require.Error(t, err)
	require.NoError(t, os.WriteFile(path, []byte("  first\n"), 0600))
	token, err := assertion(context.Background())
	require.NoError(t, err)
	require.Equal(t, "first", token)
	require.NoError(t, os.WriteFile(path, []byte("second"), 0600))
	token, err = assertion(context.Background())
	require.NoError(t, err)
	require.Equal(t, "second", token)
	require.NoError(t, os.WriteFile(path, []byte("  "), 0600))
	_, err = assertion(context.Background())
	require.ErrorContains(t, err, "empty")
}
