package kubernetes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/transport"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

const (
	testEKSHost   = "abcdef0123456789.gr7.eu-west-1.eks.amazonaws.com"
	testEKSIssuer = "https://oidc.eks.eu-west-1.amazonaws.com/id/ABCDEF0123456789"
	testEKSARN    = "arn:aws:eks:eu-west-1:111111111111:cluster/example-cluster"
	testCaller    = "arn:aws:sts::111111111111:assumed-role/vulngraph-eks-reader/vulngraph"
	testPrincipal = "arn:aws:iam::111111111111:role/vulngraph-eks-reader"
)

// testCA is a CA and a serving certificate for testEKSHost.
type testCA struct {
	pem  []byte
	cert tls.Certificate
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "kube-apiserver"},
		DNSNames: []string{testEKSHost}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	require.NoError(t, err)
	return testCA{
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
	}
}

// fakeAPIServer answers the collector's reads as an EKS API server would,
// only for a k8s-aws-v1. bearer token. status overrides a path's answer.
type fakeAPIServer struct {
	issuer string
	status map[string]int // path → HTTP status
	mu     sync.Mutex
	tokens []string
}

func (f *fakeAPIServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	auth := r.Header.Get("Authorization")
	f.mu.Lock()
	f.tokens = append(f.tokens, auth)
	f.mu.Unlock()
	code := f.status[r.URL.Path]
	if !strings.HasPrefix(auth, "Bearer k8s-aws-v1.") {
		code = http.StatusUnauthorized
	}
	if code == 0 && strings.HasPrefix(r.URL.Path, "/apis/") && !knownGroup(r.URL.Path) {
		code = http.StatusNotFound // an absent CRD
	}
	if code != 0 {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": code})
		return
	}
	switch r.URL.Path {
	case openIDConfigurationPath:
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": f.issuer})
	case "/api/v1/namespaces":
		_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"kube-system","uid":"uid-a"}},{"metadata":{"name":"app","uid":"uid-app"}}]}`))
	default:
		_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"1"},"items":[]}`))
	}
}

func knownGroup(path string) bool {
	for _, g := range []string{"apps", "batch", "rbac.authorization.k8s.io", "networking.k8s.io", "admissionregistration.k8s.io"} {
		if strings.HasPrefix(path, "/apis/"+g+"/") {
			return true
		}
	}
	return false
}

// startEKS serves api over TLS with ca's certificate, and returns a dial
// that reaches it whatever address client-go asks for.
func startEKS(t *testing.T, ca testCA, api http.Handler) dialFunc {
	t.Helper()
	srv := httptest.NewUnstartedServer(api)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
}

type fakeControlPlane struct {
	caller     string
	callerErr  error
	cluster    eksCluster
	describErr error
}

func (f fakeControlPlane) CallerARN(context.Context) (string, error) { return f.caller, f.callerErr }
func (f fakeControlPlane) DescribeCluster(context.Context, string) (eksCluster, error) {
	return f.cluster, f.describErr
}
func (f fakeControlPlane) Credentials() awssdk.CredentialsProvider {
	return credentials.NewStaticCredentialsProvider(fakeCreds.AccessKeyID, fakeCreds.SecretAccessKey, "")
}

func newFakeControlPlane(ca testCA) fakeControlPlane {
	return fakeControlPlane{caller: testCaller, cluster: eksCluster{
		ARN: testEKSARN, Endpoint: "https://" + testEKSHost, Issuer: testEKSIssuer, Status: "ACTIVE",
		CA: ca.pem, PublicAccess: true, PublicCIDRs: []string{"203.0.113.0/24"},
	}}
}

var testTarget = eksTarget{region: "eu-west-1", name: "example-cluster", arn: testEKSARN}

func openTestEKS(t *testing.T, cp fakeControlPlane, dial dialFunc) (*realK8s, error) {
	t.Helper()
	cl, principal, err := describeEKS(t.Context(), cp, testTarget)
	if err != nil {
		return nil, err
	}
	return openEKS(t.Context(), cp, testTarget, cl, principal, dial, time.Now)
}

// The API client trusts exactly the cluster's CA, never skips verification,
// and sends the refreshing EKS token.
func TestEKSRESTConfig_VerifiesTheClusterCA(t *testing.T) {
	ca := newTestCA(t)
	cl := newFakeControlPlane(ca).cluster
	s := newEKSSession(testTarget, cl, testPrincipal)
	rc := eksRESTConfig(cl, newEKSTokenSource(eksTokenSource{ctx: t.Context(), creds: newFakeControlPlane(ca).Credentials(),
		region: "eu-west-1", cluster: "example-cluster", now: time.Now}), safenet.NewGuardedDialer(time.Second, nil), s)
	require.Equal(t, ca.pem, rc.CAData)
	require.False(t, rc.Insecure, "TLS verification is never skipped")
	require.Empty(t, rc.BearerToken, "no static token")
	require.Nil(t, rc.Transport, "client-go builds the TLS transport from the CA")
	proxy, err := rc.Proxy(nil)
	require.NoError(t, err)
	require.Nil(t, proxy, "no proxy: the SSRF guard must see the real destination")
	tc, err := rc.TransportConfig()
	require.NoError(t, err)
	_, err = transport.TLSConfigFor(tc)
	require.NoError(t, err)

	api := &fakeAPIServer{issuer: testEKSIssuer}
	real, err := openTestEKS(t, newFakeControlPlane(ca), startEKS(t, ca, api))
	require.NoError(t, err)
	ns, err := real.ListNamespaces(t.Context())
	require.NoError(t, err)
	require.Equal(t, "uid-a", kubeSystemUID(ns))
	for _, tok := range api.tokens {
		require.True(t, strings.HasPrefix(tok, "Bearer k8s-aws-v1."), tok)
	}

	// A server presenting a certificate from another CA is refused.
	other := newTestCA(t)
	_, err = openTestEKS(t, newFakeControlPlane(other), startEKS(t, ca, api))
	require.ErrorContains(t, err, "does not verify against the certificate authority DescribeCluster returned")
}

func TestEKSIdentityMismatchIsRefused(t *testing.T) {
	ca := newTestCA(t)
	_, err := openTestEKS(t, newFakeControlPlane(ca), startEKS(t, ca, &fakeAPIServer{issuer: "https://oidc.eks.eu-west-1.amazonaws.com/id/OTHER"}))
	require.ErrorIs(t, err, errEKSIdentity, "the API server's issuer is not the cluster DescribeCluster names")

	cp := newFakeControlPlane(ca)
	cp.cluster.ARN = "arn:aws:eks:eu-west-1:222222222222:cluster/example-cluster"
	_, _, err = describeEKS(t.Context(), cp, testTarget)
	require.ErrorIs(t, err, errEKSIdentity, "cluster_arn binds the account")

}

func TestEKSForbiddenIssuerUsesDescribeCluster(t *testing.T) {
	ca := newTestCA(t)
	cp := newFakeControlPlane(ca)
	api := &fakeAPIServer{issuer: testEKSIssuer, status: map[string]int{openIDConfigurationPath: http.StatusForbidden}}
	dial := startEKS(t, ca, api)
	real, err := openTestEKS(t, cp, dial)
	require.NoError(t, err)
	issuer, err := real.ServiceAccountIssuer(t.Context())
	require.NoError(t, err)
	require.Equal(t, testEKSIssuer, issuer)
	res, err := remoteCollector(real).Collect(t.Context(), nil)
	require.NoError(t, err)
	require.False(t, res.Partial, "%v", res.PartialReasons)
	require.Equal(t, testEKSIssuer, res.Assets[0].Metadata["oidc_issuer"])
	checks := testEKS(t.Context(), cp, testTarget, "uid-a", dial, time.Now)
	require.Len(t, checks, 4)
	require.True(t, checks[2].OK)
	require.Contains(t, checks[2].Detail, "DescribeCluster")
	require.NotContains(t, checks[2].Detail, "matches")
}

func TestEKSDiscoveryServerErrorFails(t *testing.T) {
	ca := newTestCA(t)
	_, err := openTestEKS(t, newFakeControlPlane(ca), startEKS(t, ca, &fakeAPIServer{status: map[string]int{openIDConfigurationPath: http.StatusInternalServerError}}))
	require.ErrorContains(t, err, "cannot verify the API server's identity")
}

func TestDescribeEKS_NamedCauses(t *testing.T) {
	ca := newTestCA(t)
	for _, tc := range []struct {
		name string
		edit func(*fakeControlPlane)
		want string
	}{
		{"no credentials", func(f *fakeControlPlane) {
			f.callerErr = errors.New("AccessDenied: not authorized to perform sts:AssumeRole")
		}, "cannot obtain AWS credentials"},
		{"describe denied", func(f *fakeControlPlane) {
			f.describErr = &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied"}
		}, testPrincipal + " may not call eks:DescribeCluster"},
		{"not found", func(f *fakeControlPlane) {
			f.describErr = &smithy.GenericAPIError{Code: "ResourceNotFoundException", Message: "no"}
		}, "EKS cluster example-cluster not found in eu-west-1"},
		{"creating", func(f *fakeControlPlane) { f.cluster.Status = "CREATING" }, "is CREATING, not ACTIVE"},
		{"endpoint outside EKS", func(f *fakeControlPlane) { f.cluster.Endpoint = "https://169.254.169.254" }, "not an EKS API endpoint"},
		{"no CA", func(f *fakeControlPlane) { f.cluster.CA = nil }, "no usable certificate authority"},
		{"no issuer", func(f *fakeControlPlane) { f.cluster.Issuer = "" }, "no EKS OIDC issuer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := newFakeControlPlane(ca)
			tc.edit(&cp)
			_, _, err := describeEKS(t.Context(), cp, testTarget)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestEKSEndpoint(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://" + testEKSHost:                    true,
		"https://" + strings.ToUpper(testEKSHost):   true,
		"https://" + testEKSHost + ":443":           true,
		"http://" + testEKSHost:                     false,
		"https://" + testEKSHost + ":8443":          false,
		"https://" + testEKSHost + "/x":             false,
		"https://x.gr7.us-east-1.eks.amazonaws.com": false,
		"https://.eu-west-1.eks.amazonaws.com":      false,
		"https://eu-west-1.eks.amazonaws.com.evil":  false,
		"https://user@" + testEKSHost:               false,
	} {
		_, err := eksEndpoint(raw, "eu-west-1")
		require.Equal(t, ok, err == nil, raw)
	}
	_, err := eksEndpoint("https://x.sk1.cn-north-1.eks.amazonaws.com.cn", "cn-north-1")
	require.NoError(t, err)
}

func TestIAMPrincipalAndAPIResource(t *testing.T) {
	require.Equal(t, testPrincipal, iamPrincipal(testCaller))
	require.Equal(t, "arn:aws:iam::111111111111:user/u", iamPrincipal("arn:aws:iam::111111111111:user/u"))
	for path, want := range map[string]string{
		"/api/v1/namespaces":                       "namespaces",
		"/api/v1/namespaces/app/pods":              "pods",
		"/api/v1/namespaces/app/pods/p/log":        "pods/log",
		"/apis/rbac.authorization.k8s.io/v1/roles": "roles.rbac.authorization.k8s.io",
		"/apis/apps/v1/namespaces/app/deployments": "deployments.apps",
		openIDConfigurationPath:                    openIDConfigurationPath,
	} {
		require.Equal(t, want, apiResource(path), path)
	}
}

func remoteCollector(real *realK8s) *Collector {
	return &Collector{newClient: func(context.Context, map[string]string) (k8sAPI, string, error) {
		return real, "example-cluster", nil
	}}
}

// A refused best-effort read makes the sweep partial with a named cause, so
// nothing it did not read is retired; a refused required read fails it.
func TestEKSPermissionGapsArePartialWithANamedCause(t *testing.T) {
	ca := newTestCA(t)
	api := &fakeAPIServer{issuer: testEKSIssuer, status: map[string]int{
		"/apis/rbac.authorization.k8s.io/v1/roles":        http.StatusForbidden,
		"/apis/rbac.authorization.k8s.io/v1/rolebindings": http.StatusForbidden,
	}}
	real, err := openTestEKS(t, newFakeControlPlane(ca), startEKS(t, ca, api))
	require.NoError(t, err)
	res, err := remoteCollector(real).Collect(t.Context(), nil)
	require.NoError(t, err)
	require.True(t, res.Partial, "a refused read disables deletion for the sweep")
	require.Len(t, res.PartialReasons, 1)
	require.Contains(t, res.PartialReasons[0], "the EKS access entry for "+testPrincipal+" does not grant list on rolebindings.rbac.authorization.k8s.io, roles.rbac.authorization.k8s.io")
	for _, se := range res.CompletedEnumerations {
		require.NotEqual(t, "cluster/roles", se.Scope)
		require.NotEqual(t, "cluster/rolebindings", se.Scope)
	}
	require.NotEmpty(t, res.Assets, "what was read is kept")

	api.status = map[string]int{"/api/v1/namespaces/app/pods": http.StatusForbidden}
	real, err = openTestEKS(t, newFakeControlPlane(ca), startEKS(t, ca, api))
	require.NoError(t, err)
	res, err = remoteCollector(real).Collect(t.Context(), nil)
	require.ErrorContains(t, err, "the EKS access entry for "+testPrincipal+" does not grant")
	require.Empty(t, res.CompletedEnumerations, "a failed sweep proves nothing complete")
}

func TestEKSUnauthorizedAndUnreachableAreNamed(t *testing.T) {
	ca := newTestCA(t)
	api := &fakeAPIServer{issuer: testEKSIssuer}
	real, err := openTestEKS(t, newFakeControlPlane(ca), startEKS(t, ca, api))
	require.NoError(t, err)
	api.status = map[string]int{"/api/v1/namespaces": http.StatusUnauthorized}
	_, err = remoteCollector(real).Collect(t.Context(), nil)
	require.ErrorContains(t, err, "stopped accepting Vulngraph's token mid-sync", "a 401 after the API server answered is an expired or revoked token")

	_, err = openTestEKS(t, newFakeControlPlane(ca), startEKS(t, ca, &fakeAPIServer{issuer: testEKSIssuer,
		status: map[string]int{openIDConfigurationPath: http.StatusUnauthorized}}))
	require.ErrorContains(t, err, "rejected "+testPrincipal+": no EKS access entry")

	// The production dial refuses a private endpoint unless allowed.
	cp := newFakeControlPlane(ca)
	cp.cluster.PublicAccess = false
	blocked := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return safenet.NewGuardedDialer(time.Second, nil)(ctx, network, "10.0.0.10:443")
	}
	_, err = openTestEKS(t, cp, blocked)
	require.ErrorIs(t, err, safenet.ErrSSRFBlocked)
	require.ErrorContains(t, err, "resolves to a private address, which Vulngraph refuses unless endpoint_allow_cidrs")

	refused := func(ctx context.Context, network, _ string) (net.Conn, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		require.NoError(t, ln.Close())
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	_, err = openTestEKS(t, cp, refused)
	require.ErrorContains(t, err, "not reachable from Vulngraph (private endpoint)")
	cp.cluster.PublicAccess = true
	_, err = openTestEKS(t, cp, refused)
	require.ErrorContains(t, err, "the public endpoint admits only 203.0.113.0/24")
}

func TestTestEKS(t *testing.T) {
	ca := newTestCA(t)
	checks := testEKS(t.Context(), newFakeControlPlane(ca), testTarget, "uid-a", startEKS(t, ca, &fakeAPIServer{issuer: testEKSIssuer}), time.Now)
	require.Len(t, checks, 4)
	for _, c := range checks {
		require.True(t, c.OK, c.Name+": "+c.Detail)
	}
	require.Contains(t, checks[3].Detail, "kube-system UID uid-a")

	checks = testEKS(t.Context(), newFakeControlPlane(ca), testTarget, "uid-b", startEKS(t, ca, &fakeAPIServer{issuer: testEKSIssuer}), time.Now)
	require.False(t, checks[3].OK)
	require.Contains(t, checks[3].Detail, "this is another cluster")

	cp := newFakeControlPlane(ca)
	cp.describErr = &smithy.GenericAPIError{Code: "AccessDeniedException"}
	checks = testEKS(t.Context(), cp, testTarget, "", nil, time.Now)
	require.Len(t, checks, 2)
	require.True(t, checks[0].OK)
	require.False(t, checks[1].OK)
}

// The in-cluster client is untouched by the remote session: no settle step
// alters its result.
func TestInClusterClientSettlesUnchanged(t *testing.T) {
	res := collect.Result{Partial: false}
	got, err := (&realK8s{}).settle(res, nil)
	require.NoError(t, err)
	require.Equal(t, res, got)
	wantErr := errors.New("boom")
	_, err = (&realK8s{}).settle(res, wantErr)
	require.Same(t, wantErr, err)
}

// mode eks is routed to the remote client; anything else stays in-cluster.
func TestDefaultClientDispatch(t *testing.T) {
	_, _, err := defaultClient(t.Context(), map[string]string{"mode": "eks"})
	require.ErrorContains(t, err, "mode eks requires region and cluster_name")
	_, _, err = defaultClient(t.Context(), map[string]string{"cluster_name": "c"})
	require.ErrorContains(t, err, "in-cluster config")
}

// A remote sweep the session saw refused or fail may have lost a
// ServiceAccount list the collector did not see fail, so the cluster stops
// claiming its ServiceAccounts read. A clean session keeps the claim.
func TestEKSSettle_RefusedReadDropsServiceAccountsComplete(t *testing.T) {
	sweep := func() collect.Result {
		return collect.Result{Assets: []asset.Asset{{ID: "prod", Type: "k8s_cluster",
			Metadata: map[string]string{asset.MetaServiceAccountsComplete: "true"}}}}
	}
	clean, err := newEKSSession(testTarget, eksCluster{}, testPrincipal).settle(sweep(), nil)
	require.NoError(t, err)
	require.Equal(t, "true", clean.Assets[0].Metadata[asset.MetaServiceAccountsComplete])

	s := newEKSSession(testTarget, eksCluster{}, testPrincipal)
	s.denied["serviceaccounts"] = true
	refused, err := s.settle(sweep(), nil)
	require.NoError(t, err)
	require.True(t, refused.Partial)
	require.NotContains(t, refused.Assets[0].Metadata, asset.MetaServiceAccountsComplete)
}
