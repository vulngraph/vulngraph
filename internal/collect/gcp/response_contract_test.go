package gcp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	cloudfunctions "google.golang.org/api/cloudfunctions/v1"
	compute "google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
	sqladmin "google.golang.org/api/sqladmin/v1"
)

func TestResponseContractGCPIncompleteSuccessMustReturnError(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		read       func(*testing.T, *httptest.Server) error
	}{
		{"functions_unreachable", `{"functions":[],"unreachable":["europe-west1"]}`, func(t *testing.T, s *httptest.Server) error {
			client, err := cloudfunctions.NewService(t.Context(), option.WithHTTPClient(s.Client()), option.WithEndpoint(s.URL+"/"))
			require.NoError(t, err)
			_, err = collectFunctions(t.Context(), &realFunctions{svc: client}, "project", time.Now())
			return err
		}},
		{"sql_region_unreachable", `{"items":[],"warnings":[{"code":"REGION_UNREACHABLE","region":"europe-west1"}]}`, func(t *testing.T, s *httptest.Server) error {
			client, err := sqladmin.NewService(t.Context(), option.WithHTTPClient(s.Client()), option.WithEndpoint(s.URL+"/"))
			require.NoError(t, err)
			_, err = collectCloudSQL(t.Context(), &realCloudSQL{svc: client}, "project", time.Now())
			return err
		}},
		{"forwarding_rules_unreachable", `{"items":{},"unreachables":["europe-west1"]}`, func(t *testing.T, s *httptest.Server) error {
			client, err := compute.NewService(t.Context(), option.WithHTTPClient(s.Client()), option.WithEndpoint(s.URL+"/"))
			require.NoError(t, err)
			_, err = collectForwardingRules(t.Context(), client, "project", time.Now())
			return err
		}},
		{"forwarding_rules_scope_warning", `{"items":{"regions/europe-west1":{"warning":{"code":"UNREACHABLE"}}}}`, func(t *testing.T, s *httptest.Server) error {
			client, err := compute.NewService(t.Context(), option.WithHTTPClient(s.Client()), option.WithEndpoint(s.URL+"/"))
			require.NoError(t, err)
			_, err = collectForwardingRules(t.Context(), client, "project", time.Now())
			return err
		}},
		{"ssl_certificates_unreachable", `{"items":{},"unreachables":["europe-west1"]}`, func(t *testing.T, s *httptest.Server) error {
			client, err := compute.NewService(t.Context(), option.WithHTTPClient(s.Client()), option.WithEndpoint(s.URL+"/"))
			require.NoError(t, err)
			_, err = collectGCPSSLCerts(t.Context(), client, "project", time.Now())
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			require.Error(t, tc.read(t, srv), "the provider explicitly reported incomplete coverage")
		})
	}
}

func TestResponseContractGCPValidEmptyAndExistingWarningGuards(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		incomplete bool
	}{
		{"valid_empty", `{"items":{"zones/europe-west1-b":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`, false},
		{"explicit_unreachable", `{"items":{},"unreachables":["europe-west1-b"]}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			svc, err := compute.NewService(t.Context(), option.WithHTTPClient(srv.Client()), option.WithEndpoint(srv.URL+"/"))
			require.NoError(t, err)
			_, unreachable, err := (&realCompute{svc: svc}).ListInstances(t.Context(), "project")
			require.NoError(t, err)
			require.Equal(t, tc.incomplete, len(unreachable) > 0)
		})
	}
}
