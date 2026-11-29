package okta

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResponseContractOktaNullInventoryIsNotComplete(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`null`))
	}))
	defer srv.Close()
	c := &Collector{client: srv.Client()}
	result, err := c.Collect(t.Context(), map[string]string{"domain": srv.URL, "api_token": "test"})
	require.True(t, err != nil || result.Partial, "null inventory must not report success without Partial")
}

func TestResponseContractOktaNullFactorsStayUnknown(t *testing.T) {
	srv := oktaFake(t, &fakeOpts{factorsFor: map[string]string{"u1": `null`}})
	defer srv.Close()
	assets, _, partial := collectFrom(t, srv)
	require.NotContains(t, assets["okta:u1"].Metadata, "mfa_enabled")
	require.True(t, partial)
}
