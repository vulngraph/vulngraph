package azure

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// DefaultOIDCTokenFile is the projected service-account token path in Kubernetes.
const DefaultOIDCTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// Credential constructs the configured Azure credential. Empty auth_mode keeps
// the historic automatic service-principal/ambient selection.
func Credential(_ context.Context, cfg map[string]string) (azcore.TokenCredential, error) {
	tenant, client := cfg["tenant_id"], cfg["client_id"]
	mode := cfg["auth_mode"]
	if mode == "" {
		switch {
		case tenant != "" && client != "" && cfg["client_certificate_pem"] != "":
			mode = "client_certificate"
		case tenant != "" && client != "" && cfg["client_secret"] != "":
			mode = "client_secret"
		default:
			mode = "ambient"
		}
	}
	switch mode {
	case "ambient":
		c, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return nil, fmt.Errorf("Credential: ambient: %w", err)
		}
		return c, nil
	case "client_secret":
		if tenant == "" || client == "" || cfg["client_secret"] == "" {
			return nil, fmt.Errorf("Credential: client_secret requires tenant_id, client_id and client_secret")
		}
		c, err := azidentity.NewClientSecretCredential(tenant, client, cfg["client_secret"], nil)
		if err != nil {
			return nil, fmt.Errorf("Credential: client_secret: %w", err)
		}
		return c, nil
	case "client_certificate":
		if tenant == "" || client == "" || cfg["client_certificate_pem"] == "" {
			return nil, fmt.Errorf("Credential: client_certificate requires tenant_id, client_id and client_certificate_pem")
		}
		var password []byte
		if p := cfg["client_certificate_password"]; p != "" {
			password = []byte(p)
		}
		certs, key, err := azidentity.ParseCertificates([]byte(cfg["client_certificate_pem"]), password)
		if err != nil {
			return nil, fmt.Errorf("Credential: client_certificate parse: %w", err)
		}
		c, err := azidentity.NewClientCertificateCredential(tenant, client, certs, key, nil)
		if err != nil {
			return nil, fmt.Errorf("Credential: client_certificate: %w", err)
		}
		return c, nil
	case "workload_identity_oidc":
		if tenant == "" || client == "" {
			return nil, fmt.Errorf("Credential: workload_identity_oidc requires tenant_id and client_id")
		}
		file := cfg["oidc_token_file"]
		if file == "" {
			file = DefaultOIDCTokenFile
		}
		c, err := azidentity.NewClientAssertionCredential(tenant, client, oidcAssertion(file), nil)
		if err != nil {
			return nil, fmt.Errorf("Credential: workload_identity_oidc: %w", err)
		}
		return c, nil
	default:
		return nil, fmt.Errorf("Credential: unknown auth_mode %q", mode)
	}
}

func credential(ctx context.Context, cfg map[string]string) (azcore.TokenCredential, error) {
	return Credential(ctx, cfg)
}

func oidcAssertion(file string) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("OIDC assertion: %w", err)
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("OIDC assertion: read token file: %w", err)
		}
		token := strings.TrimSpace(string(b))
		if token == "" {
			return "", fmt.Errorf("OIDC assertion: token file is empty")
		}
		return token, nil
	}
}
