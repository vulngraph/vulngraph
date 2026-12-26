package kubernetes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// eks_session.go judges a remote EKS sweep by what crossed the wire. A
// remote read fails in ways an in-cluster one does not (no access entry, an
// endpoint Vulngraph's network cannot reach, a token the API server stops
// accepting), and each must reach the connector as its named cause, never as
// an empty cluster. The collector tolerates a forbidden best-effort list
// in-cluster; here every refusal also makes the sweep partial, so no
// deletion is decided from a read the access entry cut short.

// eksRemoteRBAC is the standalone read-only RBAC the docs tell operators to
// bind the access entry's group to.
const eksRemoteRBAC = "deploy/kubernetes/eks-remote-collector-rbac.yaml"

type eksSession struct {
	cluster, region, principal, endpoint string
	public, private                      bool
	publicCIDRs                          []string

	mu       sync.Mutex
	answered int
	// unauthorized counts 401s; lateUnauthorized is a 401 after the API
	// server had already answered this session (the token stopped working).
	unauthorized     int
	lateUnauthorized bool
	denied           map[string]bool // resource → a 403 was seen
	transportErr     error           // first request that got no answer
}

func newEKSSession(t eksTarget, cl eksCluster, principal string) *eksSession {
	return &eksSession{
		cluster: t.name, region: t.region, principal: principal, endpoint: cl.Endpoint,
		public: cl.PublicAccess, private: cl.PrivateAccess, publicCIDRs: cl.PublicCIDRs,
		denied: map[string]bool{},
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// observe records every request's outcome.
func (s *eksSession) observe(rt http.RoundTripper) http.RoundTripper {
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		resp, err := rt.RoundTrip(req)
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case err != nil:
			if s.transportErr == nil && !errors.Is(err, context.Canceled) {
				s.transportErr = err
			}
		case resp.StatusCode == http.StatusUnauthorized:
			if s.unauthorized == 0 {
				s.lateUnauthorized = s.answered > 0
			}
			s.unauthorized++
		case resp.StatusCode == http.StatusForbidden:
			s.denied[apiResource(req.URL.Path)] = true
			s.answered++
		default:
			s.answered++
		}
		return resp, err
	})
}

// apiResource names the resource of an API path ("pods",
// "roles.rbac.authorization.k8s.io", "pods/log"); a non-resource path is
// returned as is.
func apiResource(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	var group string
	var rest []string
	switch {
	case len(parts) >= 3 && parts[0] == "api":
		rest = parts[2:]
	case len(parts) >= 4 && parts[0] == "apis":
		group, rest = parts[1], parts[3:]
	default:
		return path
	}
	if len(rest) > 2 && rest[0] == "namespaces" {
		rest = rest[2:]
	}
	name := rest[0]
	if len(rest) == 3 {
		name += "/" + rest[2]
	}
	if group != "" {
		name += "." + group
	}
	return name
}

func (s *eksSession) unauthorizedCause() string {
	s.mu.Lock()
	late := s.lateUnauthorized
	s.mu.Unlock()
	if late {
		return fmt.Sprintf("the API server of EKS cluster %s stopped accepting Vulngraph's token mid-sync (it expired, or the access entry for %s was removed)", s.cluster, s.principal)
	}
	return fmt.Sprintf("the API server of EKS cluster %s rejected %s: no EKS access entry (or aws-auth mapping) for it", s.cluster, s.principal)
}

func (s *eksSession) forbiddenCause(resources []string) string {
	what := "a read the collector needs"
	if len(resources) > 0 {
		what = "list on " + strings.Join(resources, ", ")
	}
	return fmt.Sprintf("the EKS access entry for %s does not grant %s on cluster %s; bind its Kubernetes group to %s", s.principal, what, s.cluster, eksRemoteRBAC)
}

func (s *eksSession) unreachableCause(blocked bool) string {
	switch {
	case blocked:
		return fmt.Sprintf("endpoint %s resolves to a private address, which Vulngraph refuses unless endpoint_allow_cidrs names that subnet (the cluster's VPC CIDR, reachable from Vulngraph's network)", s.endpoint)
	case !s.public:
		return fmt.Sprintf("endpoint %s not reachable from Vulngraph (private endpoint): run Vulngraph where the cluster's VPC is routable, allow its security group on 443, and set endpoint_allow_cidrs", s.endpoint)
	case !slices.Contains(s.publicCIDRs, "0.0.0.0/0"):
		return fmt.Sprintf("endpoint %s not reachable from Vulngraph: the public endpoint admits only %s; add Vulngraph's egress address", s.endpoint, strings.Join(s.publicCIDRs, ", "))
	}
	return fmt.Sprintf("endpoint %s not reachable from Vulngraph's network", s.endpoint)
}

// explain prefixes err with its named cause when it has one.
func (s *eksSession) explain(err error) error {
	if err == nil {
		return nil
	}
	var cause string
	var unknownCA x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var verify *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case apierrors.IsUnauthorized(err):
		cause = s.unauthorizedCause()
	case apierrors.IsForbidden(err):
		cause = s.forbiddenCause(nil)
	case errors.Is(err, safenet.ErrSSRFBlocked):
		cause = s.unreachableCause(true)
	case errors.As(err, &unknownCA), errors.As(err, &hostname), errors.As(err, &verify):
		cause = fmt.Sprintf("the API server at %s does not verify against the certificate authority DescribeCluster returned for %s", s.endpoint, s.cluster)
	case errors.As(err, &netErr), errors.Is(err, context.DeadlineExceeded):
		cause = s.unreachableCause(false)
	default:
		return err
	}
	return fmt.Errorf("%s: %w", cause, err)
}

// settle names the cause of a failed sweep, and makes a finished one partial
// with a named reason for every refusal or lost request it saw.
func (s *eksSession) settle(res collect.Result, err error) (collect.Result, error) {
	if err != nil {
		return res, s.explain(err)
	}
	s.mu.Lock()
	denied := make([]string, 0, len(s.denied))
	for r := range s.denied {
		denied = append(denied, r)
	}
	unauthorized, transportErr := s.unauthorized, s.transportErr
	s.mu.Unlock()
	slices.Sort(denied)

	var reasons []string
	if len(denied) > 0 {
		reasons = append(reasons, s.forbiddenCause(denied))
	}
	if unauthorized > 0 {
		reasons = append(reasons, s.unauthorizedCause())
	}
	if transportErr != nil {
		reasons = append(reasons, s.explain(transportErr).Error())
	}
	if len(reasons) > 0 {
		res.Partial = true
		res.PartialReasons = append(res.PartialReasons, reasons...)
		// A refused or failed read may have been a ServiceAccount list the
		// sweep did not see fail, so the cluster no longer claims them read.
		for i := range res.Assets {
			if res.Assets[i].Type == "k8s_cluster" {
				delete(res.Assets[i].Metadata, asset.MetaServiceAccountsComplete)
			}
		}
	}
	return res, nil
}

// settle hands a finished sweep to the remote session, when there is one.
func (r *realK8s) settle(res collect.Result, err error) (collect.Result, error) {
	if r.remote == nil {
		return res, err
	}
	return r.remote.settle(res, err)
}
