package google

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/testutil/collectbench"
)

func TestResponseContractWorkspaceInventory(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		good       bool
	}{
		{"empty", `{"kind":"admin#directory#users","users":[]}`, true},
		{"null_response", `null`, false},
		{"missing_email", `{"users":[{"id":"123"}]}`, false},
		{"null_user", `{"users":[null]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, cfg := workspaceFixture(t, 0)
			transport := c.client.Transport
			c.client.Transport = collectbench.Transport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "admin.googleapis.com" {
					return collectbench.Response(req, tc.body), nil
				}
				return transport.RoundTrip(req)
			})
			res, err := c.Collect(t.Context(), cfg)
			if tc.good {
				require.NoError(t, err)
				require.Empty(t, res.Assets)
				require.False(t, res.Partial)
			} else {
				require.True(t, err != nil || res.Partial, "unobserved users cannot be a successful inventory")
			}
		})
	}
}
