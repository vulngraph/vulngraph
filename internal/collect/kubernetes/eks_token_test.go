package kubernetes

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/stretchr/testify/require"
)

// Fake credentials and a fixed clock: no AWS call is made anywhere here.
var (
	fakeCreds   = awssdk.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", SessionToken: "FAKESESSIONTOKEN"}
	fixedSignAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
)

func decodeEKSToken(t *testing.T, tok string) *url.URL {
	t.Helper()
	body, ok := strings.CutPrefix(tok, "k8s-aws-v1.")
	require.True(t, ok, "token carries the k8s-aws-v1. prefix")
	require.NotContains(t, body, "=", "base64url without padding, as aws-iam-authenticator encodes it")
	raw, err := base64.RawURLEncoding.DecodeString(body)
	require.NoError(t, err)
	u, err := url.Parse(string(raw))
	require.NoError(t, err)
	return u
}

// sigV4 recomputes a presigned GET's signature from its own query string, by
// the published SigV4 algorithm, independently of the SDK signer.
func sigV4(u *url.URL, secret, region, cluster string, at time.Time) string {
	q := u.Query()
	q.Del("X-Amz-Signature")
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, url.QueryEscape(k)+"="+strings.ReplaceAll(url.QueryEscape(q.Get(k)), "+", "%20"))
	}
	canonical := strings.Join([]string{
		"GET", "/", strings.Join(pairs, "&"),
		"host:" + u.Host + "\n" + "x-k8s-aws-id:" + cluster + "\n",
		"host;x-k8s-aws-id", emptyPayloadSHA256,
	}, "\n")
	day := at.Format("20060102")
	scope := day + "/" + region + "/sts/aws4_request"
	sum := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + at.Format("20060102T150405Z") + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	mac := func(key []byte, s string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(s))
		return h.Sum(nil)
	}
	k := mac(mac(mac(mac([]byte("AWS4"+secret), day), region), "sts"), "aws4_request")
	return hex.EncodeToString(mac(k, toSign))
}

func TestEKSToken_DocumentedFormat(t *testing.T) {
	tok, err := eksToken(t.Context(), fakeCreds, "eu-west-1", "example-cluster", fixedSignAt)
	require.NoError(t, err)
	u := decodeEKSToken(t, tok)

	require.Equal(t, "https", u.Scheme)
	require.Equal(t, "sts.eu-west-1.amazonaws.com", u.Host)
	q := u.Query()
	require.Equal(t, "GetCallerIdentity", q.Get("Action"))
	require.Equal(t, "2011-06-15", q.Get("Version"))
	require.Equal(t, "60", q.Get("X-Amz-Expires"))
	require.Equal(t, "AWS4-HMAC-SHA256", q.Get("X-Amz-Algorithm"))
	require.Equal(t, "AKIDEXAMPLE/20260102/eu-west-1/sts/aws4_request", q.Get("X-Amz-Credential"))
	require.Equal(t, "20260102T030405Z", q.Get("X-Amz-Date"))
	require.Equal(t, "host;x-k8s-aws-id", q.Get("X-Amz-SignedHeaders"), "the cluster header is signed")
	require.Equal(t, "FAKESESSIONTOKEN", q.Get("X-Amz-Security-Token"))
	require.Equal(t, sigV4(u, fakeCreds.SecretAccessKey, "eu-west-1", "example-cluster", fixedSignAt), q.Get("X-Amz-Signature"),
		"the signature verifies by the published SigV4 algorithm")

	again, err := eksToken(t.Context(), fakeCreds, "eu-west-1", "example-cluster", fixedSignAt)
	require.NoError(t, err)
	require.Equal(t, tok, again, "a fixed clock and credentials give a fixed token")
	other, err := eksToken(t.Context(), fakeCreds, "eu-west-1", "other-cluster", fixedSignAt)
	require.NoError(t, err)
	require.NotEqual(t, q.Get("X-Amz-Signature"), decodeEKSToken(t, other).Query().Get("X-Amz-Signature"),
		"a token for one cluster is not valid for another")

	cn, err := eksToken(t.Context(), fakeCreds, "cn-north-1", "example-cluster", fixedSignAt)
	require.NoError(t, err)
	require.Equal(t, "sts.cn-north-1.amazonaws.com.cn", decodeEKSToken(t, cn).Host)
}

// The cached source re-signs before the 15-minute validity runs out.
func TestEKSTokenSource_RefreshesBeforeExpiry(t *testing.T) {
	creds := credentials.NewStaticCredentialsProvider(fakeCreds.AccessKeyID, fakeCreds.SecretAccessKey, "")
	first, err := eksTokenSource{ctx: context.Background(), creds: creds, region: "eu-west-1", cluster: "example-cluster",
		now: func() time.Time { return fixedSignAt }}.Token()
	require.NoError(t, err)
	require.Equal(t, "Bearer", first.TokenType)
	require.Equal(t, fixedSignAt.Add(eksTokenLifetime), first.Expiry)

	// oauth2's reuse source judges expiry by the wall clock, so the signing
	// clock is set back instead: a token signed so long ago that it is inside
	// the refresh margin is re-signed on the next request. Each signing is a
	// second later than the one before, so a re-signed token differs.
	signed := time.Now().Add(-eksTokenLifetime + eksTokenRefresh/2)
	reuse := newEKSTokenSource(eksTokenSource{ctx: context.Background(), creds: creds, region: "eu-west-1", cluster: "example-cluster",
		now: func() time.Time { signed = signed.Add(time.Second); return signed }})
	a, err := reuse.Token()
	require.NoError(t, err)
	b, err := reuse.Token()
	require.NoError(t, err)
	require.NotEqual(t, a.AccessToken, b.AccessToken, "a token inside the refresh margin is never reused")

	fresh := newEKSTokenSource(eksTokenSource{ctx: context.Background(), creds: creds, region: "eu-west-1", cluster: "example-cluster", now: time.Now})
	c, err := fresh.Token()
	require.NoError(t, err)
	d, err := fresh.Token()
	require.NoError(t, err)
	require.Equal(t, c.AccessToken, d.AccessToken, "a fresh token is reused, not re-signed per request")
}
