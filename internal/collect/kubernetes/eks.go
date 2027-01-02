package kubernetes

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"golang.org/x/oauth2"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/transport"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	collectaws "github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// eks.go reads an EKS cluster from outside it (config mode "eks"), for a
// Vulngraph that does not run in the cluster, such as on ECS. Nothing is
// stored: the connector's AWS identity (ambient, or role_arn assumed from it)
// calls eks:DescribeCluster for the API endpoint and certificate authority and
// signs short-lived bearer tokens (eks_token.go). The read is bound to the
// cluster three ways before anything is collected: TLS verifies the API
// server against the CA DescribeCluster returned (never skipped), the
// endpoint must be that region's EKS domain, and, when readable, the API server's
// own OIDC issuer must equal the one DescribeCluster names. The kube-system UID is then
// verified by the same scope gate as an in-cluster read
// (collect.ObserveKubernetesIdentity), so a remote connector and an in-cluster
// one can neither share a scope nor stand in for each other's cluster.
//
// The endpoint comes from AWS, but the connector names the cluster, so the
// dial is safenet's SSRF guard (NewGuardedDialer): a private address, such as
// a private endpoint, is refused unless endpoint_allow_cidrs opens its
// subnet, and the metadata range never. client-go builds the TLS transport
// itself, from the cluster CA, around that dial; no proxy is consulted, so
// the guard sees the real destination.

// errEKSIdentity marks a cluster that is not the one the connector names.
var errEKSIdentity = errors.New("EKS cluster identity mismatch")

const (
	// eksDialTimeout bounds one TCP connect to the API server.
	eksDialTimeout = 10 * time.Second
	// eksCallTimeout bounds each AWS call made before collection starts.
	eksCallTimeout = 30 * time.Second
)

// eksTarget is the cluster a connector names.
type eksTarget struct {
	region, name, arn string
	allow             []netip.Prefix
}

func eksTargetFrom(cfg map[string]string) (eksTarget, error) {
	t := eksTarget{region: cfg["region"], name: cfg["cluster_name"], arn: cfg["cluster_arn"]}
	if t.region == "" || t.name == "" {
		return eksTarget{}, fmt.Errorf("mode eks requires region and cluster_name")
	}
	allow, err := safenet.ParseAllowPrefixes(cfg["endpoint_allow_cidrs"])
	if err != nil {
		return eksTarget{}, fmt.Errorf("endpoint_allow_cidrs: %w", err)
	}
	t.allow = allow
	return t, nil
}

// eksCluster is what DescribeCluster says about the cluster.
type eksCluster struct {
	ARN, Endpoint, Issuer, Status string
	CA                            []byte // PEM
	PublicAccess, PrivateAccess   bool
	PublicCIDRs                   []string
}

// eksControlPlane is the AWS side of a remote read, small enough to fake.
type eksControlPlane interface {
	CallerARN(ctx context.Context) (string, error)
	DescribeCluster(ctx context.Context, name string) (eksCluster, error)
	Credentials() awssdk.CredentialsProvider
}

type awsEKS struct {
	eks   *eks.Client
	sts   *sts.Client
	creds awssdk.CredentialsProvider
}

func newAWSEKS(cfg awssdk.Config) awsEKS {
	return awsEKS{eks: eks.NewFromConfig(cfg), sts: sts.NewFromConfig(cfg), creds: cfg.Credentials}
}

func (a awsEKS) Credentials() awssdk.CredentialsProvider { return a.creds }

func (a awsEKS) CallerARN(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, eksCallTimeout)
	defer cancel()
	out, err := a.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", fmt.Errorf("CallerARN: %w", err)
	}
	return awssdk.ToString(out.Arn), nil
}

func (a awsEKS) DescribeCluster(ctx context.Context, name string) (eksCluster, error) {
	ctx, cancel := context.WithTimeout(ctx, eksCallTimeout)
	defer cancel()
	out, err := a.eks.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: awssdk.String(name)})
	if err != nil {
		return eksCluster{}, fmt.Errorf("DescribeCluster: %w", err)
	}
	return eksClusterFrom(out.Cluster)
}

func eksClusterFrom(c *ekstypes.Cluster) (eksCluster, error) {
	if c == nil {
		return eksCluster{}, fmt.Errorf("DescribeCluster returned no cluster")
	}
	out := eksCluster{ARN: awssdk.ToString(c.Arn), Endpoint: awssdk.ToString(c.Endpoint), Status: string(c.Status)}
	if c.CertificateAuthority != nil {
		ca, err := base64.StdEncoding.DecodeString(awssdk.ToString(c.CertificateAuthority.Data))
		if err != nil {
			return eksCluster{}, fmt.Errorf("decode the cluster certificate authority: %w", err)
		}
		out.CA = ca
	}
	if c.Identity != nil && c.Identity.Oidc != nil {
		out.Issuer = awssdk.ToString(c.Identity.Oidc.Issuer)
	}
	if v := c.ResourcesVpcConfig; v != nil {
		out.PublicAccess, out.PrivateAccess, out.PublicCIDRs = v.EndpointPublicAccess, v.EndpointPrivateAccess, v.PublicAccessCidrs
	}
	return out, nil
}

// iamPrincipal names the IAM role behind an assumed-role session ARN, which is
// what an EKS access entry is created for; any other ARN is returned as is.
func iamPrincipal(callerARN string) string {
	parts := strings.Split(callerARN, ":")
	if len(parts) != 6 || parts[2] != "sts" {
		return callerARN
	}
	res := strings.Split(parts[5], "/")
	if len(res) < 2 || res[0] != "assumed-role" {
		return callerARN
	}
	return fmt.Sprintf("arn:%s:iam::%s:role/%s", parts[1], parts[4], res[1])
}

// describeEKS resolves the AWS identity and the cluster, and checks
// everything DescribeCluster alone can prove before a byte goes to the API
// server.
func describeEKS(ctx context.Context, cp eksControlPlane, t eksTarget) (eksCluster, string, error) {
	caller, err := cp.CallerARN(ctx)
	if err != nil {
		return eksCluster{}, "", fmt.Errorf("cannot obtain AWS credentials for the EKS read (check role_arn, its trust policy and external_id): %w", err)
	}
	principal := iamPrincipal(caller)
	cl, err := cp.DescribeCluster(ctx, t.name)
	if err != nil {
		var api smithy.APIError
		if errors.As(err, &api) {
			switch api.ErrorCode() {
			case "AccessDeniedException":
				return eksCluster{}, principal, fmt.Errorf("%s may not call eks:DescribeCluster on %s in %s; grant it to that role: %w", principal, t.name, t.region, err)
			case "ResourceNotFoundException":
				return eksCluster{}, principal, fmt.Errorf("EKS cluster %s not found in %s in the account of %s: %w", t.name, t.region, principal, err)
			}
		}
		return eksCluster{}, principal, fmt.Errorf("eks:DescribeCluster %s: %w", t.name, err)
	}
	if t.arn != "" && cl.ARN != t.arn {
		return eksCluster{}, principal, fmt.Errorf("%w: cluster_arn is %s, but %s in %s is %s", errEKSIdentity, t.arn, t.name, t.region, cl.ARN)
	}
	if cl.Status != string(ekstypes.ClusterStatusActive) && cl.Status != string(ekstypes.ClusterStatusUpdating) {
		return eksCluster{}, principal, fmt.Errorf("EKS cluster %s is %s, not ACTIVE", t.name, cl.Status)
	}
	if cl.Endpoint, err = eksEndpoint(cl.Endpoint, t.region); err != nil {
		return eksCluster{}, principal, err
	}
	if !x509.NewCertPool().AppendCertsFromPEM(cl.CA) {
		return eksCluster{}, principal, fmt.Errorf("DescribeCluster returned no usable certificate authority for %s", t.name)
	}
	if !isEKSIssuer(cl.Issuer) {
		return eksCluster{}, principal, fmt.Errorf("DescribeCluster returned no EKS OIDC issuer for %s (%q)", t.name, cl.Issuer)
	}
	return cl, principal, nil
}

// eksEndpoint accepts only an https endpoint in region's EKS domain on the
// default port, and returns it in canonical form.
func eksEndpoint(raw, region string) (string, error) {
	u, err := url.Parse(raw)
	bad := err != nil || u.Scheme != "https" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || (u.Port() != "" && u.Port() != "443")
	suffix := "." + region + ".eks.amazonaws.com"
	if strings.HasPrefix(region, "cn-") {
		suffix += ".cn"
	}
	host := ""
	if !bad {
		host = strings.ToLower(u.Hostname())
	}
	if bad || !strings.HasSuffix(host, suffix) || len(host) == len(suffix) {
		return "", fmt.Errorf("DescribeCluster returned endpoint %q, which is not an EKS API endpoint in %s", raw, region)
	}
	return "https://" + host, nil
}

type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// eksRESTConfig is the API client config: TLS verified against the cluster
// CA, the guarded dial, no proxy, and the refreshing token, all inside the
// session's observer.
func eksRESTConfig(cl eksCluster, ts oauth2.TokenSource, dial dialFunc, s *eksSession) *rest.Config {
	withToken := transport.TokenSourceWrapTransport(ts)
	return &rest.Config{
		Host:            cl.Endpoint,
		TLSClientConfig: rest.TLSClientConfig{CAData: cl.CA},
		Dial:            dial,
		Proxy:           func(*http.Request) (*url.URL, error) { return nil, nil },
		WrapTransport:   func(rt http.RoundTripper) http.RoundTripper { return s.observe(withToken(rt)) },
		UserAgent:       "vulngraph-kubernetes-collector",
		// As defaultClient: a full inventory makes many read-only lists.
		QPS: 100, Burst: 200,
	}
}

// openEKS builds the API client and checks the API server's own identity
// before returning it.
func openEKS(ctx context.Context, cp eksControlPlane, t eksTarget, cl eksCluster, principal string, dial dialFunc, now func() time.Time) (*realK8s, error) {
	s := newEKSSession(t, cl, principal)
	ts := newEKSTokenSource(eksTokenSource{ctx: ctx, creds: cp.Credentials(), region: t.region, cluster: t.name, now: now})
	rc := eksRESTConfig(cl, ts, dial, s)
	cs, err := newTypedClient(rc)
	if err != nil {
		return nil, fmt.Errorf("openEKS: build client: %w", err)
	}
	dyn, err := newDynamicClient(rc)
	if err != nil {
		return nil, fmt.Errorf("openEKS: dynamic client: %w", err)
	}
	real := &realK8s{cs: cs, dyn: dyn, clusterName: t.name, remote: s}
	issuer, err := real.ServiceAccountIssuer(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			s.mu.Lock()
			delete(s.denied, openIDConfigurationPath)
			s.mu.Unlock()
			real.issuerFallback = cl.Issuer
			return real, nil
		}
		return nil, s.explain(fmt.Errorf("cannot verify the API server's identity (get %s): %w", openIDConfigurationPath, err))
	}
	if strings.TrimRight(issuer, "/") != strings.TrimRight(cl.Issuer, "/") {
		return nil, fmt.Errorf("%w: the API server at %s reports OIDC issuer %q, but DescribeCluster names %q for %s", errEKSIdentity, cl.Endpoint, issuer, cl.Issuer, t.name)
	}
	return real, nil
}

// eksClient is defaultClient for mode eks.
func eksClient(ctx context.Context, cfg map[string]string) (k8sAPI, string, error) {
	t, err := eksTargetFrom(cfg)
	if err != nil {
		return nil, "", fmt.Errorf("eksClient: %w", err)
	}
	awsCfg, err := collectaws.RoleConfig(ctx, cfg)
	if err != nil {
		return nil, "", fmt.Errorf("eksClient: %w", err)
	}
	cp := newAWSEKS(awsCfg)
	cl, principal, err := describeEKS(ctx, cp, t)
	if err != nil {
		return nil, "", fmt.Errorf("eksClient: %w", err)
	}
	real, err := openEKS(ctx, cp, t, cl, principal, safenet.NewGuardedDialer(eksDialTimeout, t.allow), time.Now)
	if err != nil {
		return nil, "", fmt.Errorf("eksClient: %w", err)
	}
	return real, connector.KubernetesScope(cfg), nil
}
