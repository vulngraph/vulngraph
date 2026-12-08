package oci

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/keymanagement"
	"github.com/stretchr/testify/require"
)

// route answers requests whose path contains the substring. The first route
// that matches wins, so list longer paths first.
type route struct {
	contains string
	status   int
	body     string
	next     string
}

func ok(contains, body string) route { return route{contains: contains, status: 200, body: body} }
func denied(contains string) route {
	return route{contains: contains, status: 403, body: `{"code":"NotAuthorized","message":"denied"}`}
}

func testConfig(t *testing.T) map[string]string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return map[string]string{"tenancy_id": "tenant", "user_id": "user", "region": "eu-frankfurt-1", "compartment_id": "comp", "namespace": "testns", "fingerprint": "aa:bb",
		"private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}
}

func testProvider(t *testing.T, cfg map[string]string) common.ConfigurationProvider {
	t.Helper()
	p, err := providerFor(cfg)
	require.NoError(t, err)
	return p
}

func serve(t *testing.T, routes ...route) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") == "" {
			t.Error("unsigned request")
		}
		for _, rt := range routes {
			if strings.Contains(r.URL.Path, rt.contains) {
				if rt.next != "" && r.URL.Query().Get("page") == "" {
					w.Header().Set("opc-next-page", rt.next)
				}
				w.WriteHeader(rt.status)
				_, _ = w.Write([]byte(rt.body))
				return
			}
		}
		t.Errorf("unexpected path %s", r.URL.Path)
		w.WriteHeader(404)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fakeClients returns posture clients that all talk to srv.
func fakeClients(t *testing.T, cfg map[string]string, srv *httptest.Server) postureClients {
	t.Helper()
	p := testProvider(t, cfg)
	c, err := newPostureClients(p, srv.Client())
	require.NoError(t, err)
	c.identity.Host, c.block.Host, c.files.Host, c.net.Host = srv.URL, srv.URL, srv.URL, srv.URL
	c.vaults.Host, c.events.Host, c.subs.Host, c.logs.Host = srv.URL, srv.URL, srv.URL, srv.URL
	c.mgmt = func(string) (keymanagement.KmsManagementClient, error) {
		m, err := keymanagement.NewKmsManagementClientWithConfigurationProvider(p, srv.URL)
		m.HTTPClient = srv.Client()
		return m, err
	}
	return c
}
