package kubernetes

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"golang.org/x/oauth2"
)

// eks_token.go builds the bearer token an EKS API server accepts, exactly as
// `aws eks get-token` and aws-iam-authenticator do: a presigned STS
// GetCallerIdentity URL whose signature covers the x-k8s-aws-id header naming
// the cluster, base64url-encoded (no padding) behind the k8s-aws-v1. prefix.
// The API server replays the URL to STS to learn which IAM principal signed
// it, so the token carries no secret of its own and nothing is stored.

const (
	eksTokenPrefix   = "k8s-aws-v1."
	eksClusterHeader = "x-k8s-aws-id"
	// eksPresignExpires is the X-Amz-Expires the authenticator expects.
	eksPresignExpires = "60"
	// eksTokenLifetime is how long the API server accepts a token after its
	// X-Amz-Date, and eksTokenRefresh how long before that a new one is
	// signed, so a long sync never sends an expired token.
	eksTokenLifetime = 15 * time.Minute
	eksTokenRefresh  = 2 * time.Minute
	// emptyPayloadSHA256 is the SHA-256 of the empty GET body.
	emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// stsEndpoint is the regional STS endpoint the token is signed for.
func stsEndpoint(region string) string {
	if strings.HasPrefix(region, "cn-") {
		return "https://sts." + region + ".amazonaws.com.cn"
	}
	return "https://sts." + region + ".amazonaws.com"
}

// eksToken signs a token for cluster with creds at now.
func eksToken(ctx context.Context, creds awssdk.Credentials, region, cluster string, now time.Time) (string, error) {
	u := stsEndpoint(region) + "/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Expires=" + eksPresignExpires
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", fmt.Errorf("eksToken: %w", err)
	}
	req.Header.Set(eksClusterHeader, cluster)
	signed, _, err := v4.NewSigner().PresignHTTP(ctx, creds, req, emptyPayloadSHA256, "sts", region, now.UTC())
	if err != nil {
		return "", fmt.Errorf("eksToken: presign: %w", err)
	}
	return eksTokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(signed)), nil
}

// eksTokenSource signs a fresh token on each call; wrapped in
// oauth2.ReuseTokenSourceWithExpiry it is re-signed only near expiry. ctx is
// the sweep's, so credential refreshes stop with it.
type eksTokenSource struct {
	ctx     context.Context
	creds   awssdk.CredentialsProvider
	region  string
	cluster string
	now     func() time.Time
}

func (s eksTokenSource) Token() (*oauth2.Token, error) {
	creds, err := s.creds.Retrieve(s.ctx)
	if err != nil {
		return nil, fmt.Errorf("eks token: AWS credentials: %w", err)
	}
	now := s.now()
	tok, err := eksToken(s.ctx, creds, s.region, s.cluster, now)
	if err != nil {
		return nil, err
	}
	return &oauth2.Token{AccessToken: tok, TokenType: "Bearer", Expiry: now.Add(eksTokenLifetime)}, nil
}

// newEKSTokenSource is the cached, refreshing source the API client uses.
func newEKSTokenSource(s eksTokenSource) oauth2.TokenSource {
	return oauth2.ReuseTokenSourceWithExpiry(nil, s, eksTokenRefresh)
}
