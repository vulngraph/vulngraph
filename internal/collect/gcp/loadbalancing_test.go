package gcp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	compute "google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"

	"github.com/vulngraph/vulngraph/internal/collect"
)

type fakeLB struct {
	backends   []*compute.BackendService
	https      []*compute.TargetHttpsProxy
	ssl        []*compute.TargetSslProxy
	policies   []*compute.SslPolicy
	policyErr  error
	groups     map[string][]string
	groupErr   error
	httpsUnrch []string
	httpsErr   error
	sslErr     error
}

func (f fakeLB) BackendServices(context.Context, string) ([]*compute.BackendService, []string, error) {
	return f.backends, nil, nil
}
func (f fakeLB) TargetHTTPSProxies(context.Context, string) ([]*compute.TargetHttpsProxy, []string, error) {
	return f.https, f.httpsUnrch, f.httpsErr
}
func (f fakeLB) TargetSSLProxies(context.Context, string) ([]*compute.TargetSslProxy, error) {
	return f.ssl, f.sslErr
}
func (f fakeLB) SSLPolicies(context.Context, string) ([]*compute.SslPolicy, []string, error) {
	return f.policies, nil, f.policyErr
}
func (f fakeLB) GroupInstances(_ context.Context, _, url string) ([]string, error) {
	return f.groups[url], f.groupErr
}

const (
	modernLink = "https://www.googleapis.com/compute/v1/projects/p/global/sslPolicies/modern"
	weakLink   = "https://www.googleapis.com/compute/v1/projects/p/global/sslPolicies/weak-custom"
	igURL      = "https://www.googleapis.com/compute/v1/projects/p/zones/europe-west4-a/instanceGroups/web"
)

func TestCollectLoadBalancing(t *testing.T) {
	f := fakeLB{
		backends: []*compute.BackendService{
			{Name: "web", Protocol: "HTTPS", LoadBalancingScheme: "EXTERNAL_MANAGED", LogConfig: &compute.BackendServiceLogConfig{Enable: true},
				Iap: &compute.BackendServiceIAP{Enabled: true}, Backends: []*compute.Backend{{Group: igURL}}},
			{Name: "api", Region: "regions/europe-west4", LoadBalancingScheme: "INTERNAL_MANAGED"},
			{Name: "tcp", Protocol: "TCP", LoadBalancingScheme: "INTERNAL"},
			{Name: "neg", Protocol: "HTTP", Iap: &compute.BackendServiceIAP{Enabled: true},
				Backends: []*compute.Backend{{Group: "projects/p/zones/z/networkEndpointGroups/n"}}},
		},
		groups: map[string][]string{igURL: {"https://www.googleapis.com/compute/v1/projects/p/zones/europe-west4-a/instances/web-1"}},
		policies: []*compute.SslPolicy{
			{SelfLink: modernLink, Profile: "MODERN", MinTlsVersion: "TLS_1_2"},
			{SelfLink: weakLink, Profile: "CUSTOM", CustomFeatures: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}},
		},
		https: []*compute.TargetHttpsProxy{
			{Name: "k8s2-ts-abc", SslPolicy: modernLink, SslCertificates: []string{"cert-a"}},
			{Name: "default-policy"},
			{Name: "weak", SslPolicy: weakLink},
		},
		ssl: []*compute.TargetSslProxy{{Name: "tcp-tls", SslPolicy: "https://www.googleapis.com/compute/v1/projects/p/global/sslPolicies/missing"}},
	}
	got, err := collectLoadBalancing(context.Background(), f, "p", time.Now())
	require.NoError(t, err)
	md := byID(got)

	web := md["p/backend-service/global/web"]
	require.Equal(t, "true", web["logging"])
	require.Equal(t, "true", web["iap_enabled"])
	require.Equal(t, "p/europe-west4-a/web-1", web["iap_backend_instances"])
	api := md["p/backend-service/europe-west4/api"]
	require.Equal(t, "HTTP", api["protocol"], "an omitted protocol is the HTTP default")
	require.Equal(t, "false", api["logging"], "an omitted logConfig is logging off")
	require.NotContains(t, md["p/backend-service/global/tcp"], "logging", "a TCP backend is not an HTTP(S) load balancer")
	require.NotContains(t, md["p/backend-service/global/neg"], "iap_backend_instances", "NEG membership is unknown")

	ing := md["p/target-proxy/global/k8s2-ts-abc"]
	require.Equal(t, "false", ing["ssl_policy_weak"])
	require.Equal(t, "true", ing["gke_ingress"])
	require.Equal(t, "cert-a", ing["certificate_links"])
	require.Equal(t, "true", md["p/target-proxy/global/default-policy"]["ssl_policy_weak"], "no policy is the COMPATIBLE default")
	require.Equal(t, "CUSTOM profile enables TLS_RSA_WITH_3DES_EDE_CBC_SHA", md["p/target-proxy/global/weak"]["ssl_policy_weakness"])
	require.NotContains(t, md["p/target-proxy/global/tcp-tls"], "ssl_policy_weak", "an unlisted policy is unknown, never strong")
}

func TestCollectLoadBalancing_FailuresAreUnknown(t *testing.T) {
	f := fakeLB{
		backends:  []*compute.BackendService{{Name: "web", Iap: &compute.BackendServiceIAP{Enabled: true}, Backends: []*compute.Backend{{Group: igURL}}}},
		groupErr:  errors.New("denied"),
		https:     []*compute.TargetHttpsProxy{{Name: "named", SslPolicy: modernLink}, {Name: "default"}},
		policyErr: errors.New("boom"), httpsUnrch: []string{"regions/asia-east1"},
	}
	got, err := collectLoadBalancing(context.Background(), f, "p", time.Now())
	require.Error(t, err)
	md := byID(got)
	require.NotContains(t, md["p/backend-service/global/web"], "iap_backend_instances")
	require.NotContains(t, md["p/target-proxy/global/named"], "ssl_policy_weak")
	require.Equal(t, "true", md["p/target-proxy/global/default"]["ssl_policy_weak"], "the default policy needs no lookup")
}

func TestSSLPolicyWeakness(t *testing.T) {
	pol := func(p compute.SslPolicy) map[string]*compute.SslPolicy {
		p.SelfLink = "l"
		return map[string]*compute.SslPolicy{"l": &p}
	}
	for _, tc := range []struct {
		name string
		p    compute.SslPolicy
		weak bool
	}{
		{"restricted", compute.SslPolicy{Profile: "RESTRICTED"}, false},
		{"modern tls1.2", compute.SslPolicy{Profile: "MODERN", MinTlsVersion: "TLS_1_2"}, false},
		{"modern tls1.0", compute.SslPolicy{Profile: "MODERN"}, true},
		{"compatible", compute.SslPolicy{Profile: "COMPATIBLE", MinTlsVersion: "TLS_1_2"}, true},
		{"unset profile", compute.SslPolicy{}, true},
		{"custom strong", compute.SslPolicy{Profile: "CUSTOM", CustomFeatures: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}}, false},
		{"custom rsa kex", compute.SslPolicy{Profile: "CUSTOM", CustomFeatures: []string{"TLS_RSA_WITH_AES_128_GCM_SHA256"}}, true},
	} {
		weak, _, ok := sslPolicyWeakness("l", pol(tc.p))
		require.True(t, ok, tc.name)
		require.Equal(t, tc.weak, weak, tc.name)
	}
}

func TestTargetProxyPostQuantumPolicyEvidence(t *testing.T) {
	for _, mode := range []string{"ENABLED", "DEFERRED", "DEFAULT", "", "FUTURE"} {
		f := fakeLB{policies: []*compute.SslPolicy{{SelfLink: modernLink, PostQuantumKeyExchange: mode}},
			https: []*compute.TargetHttpsProxy{{Name: "web", SslPolicy: modernLink}, {Name: "implicit", CertificateMap: "certificateMaps/example"}, {Name: "missing", SslPolicy: weakLink}},
			ssl:   []*compute.TargetSslProxy{{Name: "tcp", SslPolicy: modernLink}}}
		assets, err := collectLoadBalancing(context.Background(), f, "p", time.Now())
		require.NoError(t, err)
		md := byID(assets)
		for _, name := range []string{"web", "tcp"} {
			observed := md["p/target-proxy/global/"+name]
			want := mode
			if want == "" {
				want = "DEFAULT"
			}
			require.Equal(t, want, observed["post_quantum_key_exchange_policy"])
		}
		require.Equal(t, "DEFAULT", md["p/target-proxy/global/implicit"]["post_quantum_key_exchange_policy"])
		require.NotContains(t, md["p/target-proxy/global/missing"], "post_quantum_key_exchange_policy")
	}
}

func TestTargetHTTPSProxyDefaultRequiresManagedFrontend(t *testing.T) {
	f := fakeLB{
		https: []*compute.TargetHttpsProxy{
			{Name: "ambiguous"},
			{Name: "envoy-gateway", ProxyBind: true},
			{Name: "envoy-sidecar", AuthorizationPolicy: "authorizationPolicies/mesh"},
			{Name: "managed-cert", SslCertificates: []string{"certificates/one"}},
			{Name: "regional", Region: "regions/europe-west4"},
		},
		ssl: []*compute.TargetSslProxy{{Name: "tcp"}},
	}
	got, err := collectLoadBalancing(t.Context(), f, "p", time.Now())
	require.NoError(t, err)
	md := byID(got)
	for _, id := range []string{"global/ambiguous", "global/envoy-gateway", "global/envoy-sidecar"} {
		require.Contains(t, md, "p/target-proxy/"+id)
		require.NotContains(t, md["p/target-proxy/"+id], "post_quantum_key_exchange_policy")
	}
	for _, id := range []string{"global/managed-cert", "europe-west4/regional", "global/tcp"} {
		require.Equal(t, "DEFAULT", md["p/target-proxy/"+id]["post_quantum_key_exchange_policy"])
	}
}

func TestTargetProxyRegionalPolicyFromComputeAPI(t *testing.T) {
	const policy = "https://www.googleapis.com/compute/v1/projects/p/regions/r/sslPolicies/web"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/projects/p/aggregated/targetHttpsProxies", "/projects/p/aggregated/sslPolicies":
			if r.URL.Query().Get("includeAllScopes") != "true" {
				http.Error(w, "incomplete scope request", http.StatusBadRequest)
				return
			}
			if r.URL.Query().Get("pageToken") != "" {
				http.Error(w, "denied on next page", http.StatusForbidden)
				return
			}
			if r.URL.Path == "/projects/p/aggregated/sslPolicies" {
				_, _ = io.WriteString(w, `{"nextPageToken":"next","items":{"regions/r":{"sslPolicies":[{"selfLink":"`+policy+`","postQuantumKeyExchange":"DEFERRED"}]}}}`)
			} else {
				_, _ = io.WriteString(w, `{"nextPageToken":"next","items":{"regions/r":{"targetHttpsProxies":[{"region":"regions/r","name":"web","sslPolicy":"`+policy+`"}]}}}`)
			}
		case "/projects/p/aggregated/backendServices", "/projects/p/global/targetSslProxies":
			_, _ = io.WriteString(w, "{}")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	svc, err := compute.NewService(t.Context(), option.WithHTTPClient(srv.Client()), option.WithEndpoint(srv.URL+"/"))
	require.NoError(t, err)
	got, err := collectLoadBalancing(t.Context(), &realLB{svc: svc}, "p", time.Now())
	require.ErrorContains(t, err, "SSLPolicies:")
	require.ErrorContains(t, err, "TargetHTTPSProxies:")
	require.Equal(t, "DEFERRED", byID(got)["p/target-proxy/r/web"]["post_quantum_key_exchange_policy"])
}

func TestGlobalProxyIdentitiesOnCompleteAndPartialListings(t *testing.T) {
	denied := errors.New("list denied")
	disabled := &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "SERVICE_DISABLED"}}}
	for _, tc := range []struct {
		name             string
		collide          bool
		httpsErr, sslErr error
		unreachable      []string
		wantGlobal       []string
		wantPartial      bool
	}{
		{name: "distinct", wantGlobal: []string{"web", "tcp"}},
		{name: "collision", collide: true, wantPartial: true, wantGlobal: []string{"web", "tcp"}},
		{name: "partial HTTPS page with collision", collide: true, httpsErr: denied, wantPartial: true, wantGlobal: []string{"web"}},
		{name: "partial SSL page with collision", collide: true, sslErr: denied, wantPartial: true, wantGlobal: []string{"tcp"}},
		{name: "both partial", httpsErr: denied, sslErr: denied, wantPartial: true},
		{name: "HTTPS global unreachable", unreachable: []string{"global"}, wantPartial: true, wantGlobal: []string{"web"}},
		{name: "HTTPS regional warning only", unreachable: []string{"regions/us-east1"}, wantPartial: true, wantGlobal: []string{"web", "tcp"}},
		{name: "disabled sibling cannot mask ambiguity", sslErr: disabled, wantPartial: true, wantGlobal: []string{"tcp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fakeLB{
				backends: []*compute.BackendService{{Name: "backend"}},
				https:    []*compute.TargetHttpsProxy{{Name: "web"}, {Name: "tcp", Region: "regions/r"}},
				ssl:      []*compute.TargetSslProxy{{Name: "tcp"}},
				httpsErr: tc.httpsErr, sslErr: tc.sslErr, httpsUnrch: tc.unreachable,
			}
			if tc.collide {
				f.https = append(f.https, &compute.TargetHttpsProxy{Name: "shared", SslPolicy: modernLink})
				f.ssl = append(f.ssl, &compute.TargetSslProxy{Name: "shared", SslPolicy: weakLink})
			}
			var res collect.Result
			bestEffort(t.Context(), &res, "gcp load balancing", func() error {
				assets, err := collectLoadBalancing(t.Context(), f, "p", time.Now())
				res.Assets = append(res.Assets, assets...)
				return err
			})
			require.Equal(t, tc.wantPartial, res.Partial)
			require.Empty(t, res.CompletedEnumerations)
			want := []string{"p/backend-service/global/backend", "p/target-proxy/r/tcp"}
			for _, name := range tc.wantGlobal {
				want = append(want, "p/target-proxy/global/"+name)
			}
			var ids []string
			for _, a := range res.Assets {
				ids = append(ids, a.ID)
			}
			require.ElementsMatch(t, want, ids)
		})
	}
}

func TestGlobalProxyAPIScopeWarnings(t *testing.T) {
	for _, tc := range []struct {
		name, https, ssl   string
		wantSSL, wantHTTPS bool
		wantError          bool
	}{
		{"regional HTTPS warning", `"items":{"regions/r":{"warning":{"code":"UNREACHABLE"}}}`, "", true, true, true},
		{"global HTTPS warning", `"items":{"global":{"warning":{"code":"UNREACHABLE"}}}`, "", false, true, true},
		{"unscoped HTTPS warning", `"warning":{"code":"UNREACHABLE"}`, "", false, true, true},
		{"unscoped SSL warning", "", `"warning":{"code":"UNREACHABLE"}`, true, false, true},
		{"empty page warnings", `"warning":{"code":"NO_RESULTS_ON_PAGE"}`, `"warning":{"code":"NO_RESULTS_ON_PAGE"}`, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				var page string
				switch r.URL.Path {
				case "/projects/p/aggregated/targetHttpsProxies":
					page = `"items":{"global":{"targetHttpsProxies":[{"name":"web"}]}},"nextPageToken":"next"`
					if r.URL.Query().Get("pageToken") != "" {
						page = tc.https
					}
				case "/projects/p/global/targetSslProxies":
					page = `"items":[{"name":"tcp"}],"nextPageToken":"next"`
					if r.URL.Query().Get("pageToken") != "" {
						page = tc.ssl
					}
				case "/projects/p/aggregated/backendServices", "/projects/p/aggregated/sslPolicies":
				default:
					http.NotFound(w, r)
					return
				}
				_, _ = io.WriteString(w, "{"+page+"}")
			}))
			defer srv.Close()
			svc, err := compute.NewService(t.Context(), option.WithHTTPClient(srv.Client()), option.WithEndpoint(srv.URL+"/"))
			require.NoError(t, err)
			assets, err := collectLoadBalancing(t.Context(), &realLB{svc: svc}, "p", time.Now())
			require.Equal(t, tc.wantError, err != nil)
			md := byID(assets)
			_, web := md["p/target-proxy/global/web"]
			_, tcp := md["p/target-proxy/global/tcp"]
			require.Equal(t, tc.wantHTTPS, web)
			require.Equal(t, tc.wantSSL, tcp)
		})
	}
}
