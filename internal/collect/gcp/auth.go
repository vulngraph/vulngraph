package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/credentials/externalaccount"
	"cloud.google.com/go/auth/oauth2adapt"
	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/vulngraph/vulngraph/pkg/safenet"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/impersonate"
	"google.golang.org/api/option"
)

// DefaultOIDCTokenFile is the Kubernetes projected service-account token path.
const DefaultOIDCTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// ImpersonationURL returns the IAM Credentials API endpoint for a service account.
func ImpersonationURL(saEmail string) string {
	return "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + saEmail + ":generateAccessToken"
}

type clientOptionsKey struct{}

func withClientOptions(ctx context.Context, opts []option.ClientOption) context.Context {
	return context.WithValue(ctx, clientOptionsKey{}, opts)
}

func clientOptions(ctx context.Context) []option.ClientOption {
	opts, _ := ctx.Value(clientOptionsKey{}).([]option.ClientOption)
	return opts
}

// ClientOptions builds options for all API clients in a collection.
func ClientOptions(ctx context.Context, cfg map[string]string, scopes ...string) ([]option.ClientOption, error) {
	if len(scopes) == 0 {
		scopes = []string{cloudPlatformScope}
	}
	if err := checkAmbientConfig(cfg); err != nil {
		return nil, fmt.Errorf("ClientOptions: %w", err)
	}
	var opts []option.ClientOption
	if (cfg["auth_mode"] == "" || cfg["auth_mode"] == "ambient") && cfg["impersonate_service_account"] == "" {
		// Let the API client discover ADC in the same way as before.
	} else if cfg["auth_mode"] == "workload_identity_aws" || cfg["auth_mode"] == "workload_identity_oidc" {
		creds, err := workloadCredentials(ctx, cfg, scopes)
		if err != nil {
			return nil, fmt.Errorf("ClientOptions: %w", err)
		}
		opts = append(opts, option.WithAuthCredentials(creds))
	} else {
		ts, err := TokenSource(ctx, cfg, scopes...)
		if err != nil {
			return nil, fmt.Errorf("ClientOptions: %w", err)
		}
		opts = append(opts, option.WithTokenSource(ts))
	}
	if q := cfg["quota_project"]; q != "" {
		opts = append(opts, option.WithQuotaProject(q))
	}
	return opts, nil
}

func checkAmbientConfig(cfg map[string]string) error {
	if cfg["auth_mode"] != "" && cfg["auth_mode"] != "ambient" {
		return nil
	}
	for _, key := range []string{"service_account_json", "workload_identity_audience", "service_account_impersonation_url", "oidc_token_file"} {
		if cfg[key] != "" {
			return fmt.Errorf("%s set without explicit auth_mode — refusing silent fallback to ambient ADC", key)
		}
	}
	return nil
}

// TokenSource creates a refreshable source for the selected authentication mode.
func TokenSource(ctx context.Context, cfg map[string]string, scopes ...string) (oauth2.TokenSource, error) {
	if len(scopes) == 0 {
		scopes = []string{cloudPlatformScope}
	}
	if err := checkAmbientConfig(cfg); err != nil {
		return nil, fmt.Errorf("TokenSource: %w", err)
	}
	var ts oauth2.TokenSource
	var err error
	switch cfg["auth_mode"] {
	case "", "ambient":
		if cfg["impersonate_service_account"] == "" {
			ts, err = google.DefaultTokenSource(ctx, scopes...)
		}
	case "service_account_json":
		var key struct {
			Type     string `json:"type"`
			TokenURI string `json:"token_uri"`
		}
		if cfg["service_account_json"] == "" || json.Unmarshal([]byte(cfg["service_account_json"]), &key) != nil || key.Type != "service_account" {
			return nil, fmt.Errorf("TokenSource: service_account_json must be a JSON service account credential")
		}
		if key.TokenURI != "" && key.TokenURI != "https://oauth2.googleapis.com/token" && key.TokenURI != "https://accounts.google.com/o/oauth2/token" {
			return nil, fmt.Errorf("TokenSource: service account token_uri must be a Google OAuth token endpoint")
		}
		baseScopes := scopes
		if cfg["impersonate_service_account"] != "" {
			baseScopes = []string{cloudPlatformScope}
		}
		creds, credsErr := credentials.NewCredentialsFromJSON(credentials.ServiceAccount, []byte(cfg["service_account_json"]), &credentials.DetectOptions{Scopes: baseScopes, Client: safenet.NewInternal(30 * time.Second)})
		if credsErr != nil {
			return nil, fmt.Errorf("TokenSource: service account credentials: %w", credsErr)
		}
		ts = oauth2adapt.TokenSourceFromTokenProvider(creds)
	case "workload_identity_aws", "workload_identity_oidc":
		creds, err := workloadCredentials(ctx, cfg, scopes)
		if err != nil {
			return nil, fmt.Errorf("TokenSource: %w", err)
		}
		return oauth2adapt.TokenSourceFromTokenProvider(creds), nil
	default:
		return nil, fmt.Errorf("TokenSource: unknown auth_mode %q", cfg["auth_mode"])
	}
	if err != nil {
		return nil, fmt.Errorf("TokenSource: ADC: %w", err)
	}
	if sa := cfg["impersonate_service_account"]; sa != "" {
		var opts []option.ClientOption
		if ts != nil {
			opts = append(opts, option.WithTokenSource(ts))
		}
		ts, err = impersonate.CredentialsTokenSource(ctx, impersonate.CredentialsConfig{TargetPrincipal: sa, Scopes: scopes}, opts...)
		if err != nil {
			return nil, fmt.Errorf("TokenSource: impersonation: %w", err)
		}
	}
	return ts, nil
}

func workloadCredentials(ctx context.Context, cfg map[string]string, scopes []string) (*auth.Credentials, error) {
	if cfg["workload_identity_audience"] == "" {
		return nil, fmt.Errorf("TokenSource: workload_identity_audience is required for %s", cfg["auth_mode"])
	}
	url := cfg["service_account_impersonation_url"]
	if url == "" && cfg["impersonate_service_account"] != "" {
		url = ImpersonationURL(cfg["impersonate_service_account"])
	}
	if url != "" && !validImpersonationURL(url) {
		return nil, fmt.Errorf("workloadCredentials: invalid service account impersonation URL")
	}
	options := &externalaccount.Options{Audience: cfg["workload_identity_audience"], ServiceAccountImpersonationURL: url, Scopes: scopes, QuotaProjectID: cfg["quota_project"], Client: safenet.NewInternal(30 * time.Second)}
	if cfg["auth_mode"] == "workload_identity_aws" {
		var loadOpts []func(*awsconfig.LoadOptions) error
		if cfg["aws_region"] != "" {
			loadOpts = append(loadOpts, awsconfig.WithRegion(cfg["aws_region"]))
		}
		awsCfg, loadErr := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
		if loadErr != nil {
			return nil, fmt.Errorf("TokenSource: AWS configuration: %w", loadErr)
		}
		if awsCfg.Region == "" {
			awsCfg.Region = "us-east-1"
		}
		options.SubjectTokenType = "urn:ietf:params:aws:token-type:aws4_request"
		options.AwsSecurityCredentialsProvider = &awsCredentialsProvider{cfg: awsCfg}
	} else {
		file := cfg["oidc_token_file"]
		if file == "" {
			file = DefaultOIDCTokenFile
		}
		options.SubjectTokenType = "urn:ietf:params:oauth:token-type:jwt"
		options.CredentialSource = &externalaccount.CredentialSource{File: file, Format: &externalaccount.Format{Type: "text"}}
	}
	creds, e := externalaccount.NewCredentials(options)
	if e != nil {
		return nil, fmt.Errorf("TokenSource: workload identity credentials: %w", e)
	}
	return creds, nil
}

var impersonationPath = regexp.MustCompile(`^/v1/projects/-/serviceAccounts/[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+:generateAccessToken$`)

func validImpersonationURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host == "iamcredentials.googleapis.com" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.RawPath == "" && impersonationPath.MatchString(u.Path)
}

type awsCredentialsProvider struct{ cfg awssdk.Config }

func (p *awsCredentialsProvider) AwsRegion(context.Context, *externalaccount.RequestOptions) (string, error) {
	return p.cfg.Region, nil
}

func (p *awsCredentialsProvider) AwsSecurityCredentials(ctx context.Context, _ *externalaccount.RequestOptions) (*externalaccount.AwsSecurityCredentials, error) {
	c, err := p.cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, fmt.Errorf("AwsSecurityCredentials: %w", err)
	}
	return &externalaccount.AwsSecurityCredentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken}, nil
}
