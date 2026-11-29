package azure

import (
	"net/http"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func TestSQLDatabasePageFailureMarksCollectionPartial(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			opts := readOnlyARM()
			opts.Retry = policy.RetryOptions{MaxRetries: -1}
			opts.Transport = &fakeREST{responses: map[string]fakeResponse{
				"/subscriptions/sub/providers/Microsoft.Sql/servers":                                 {body: `{"value":[{"id":"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Sql/servers/sql","name":"sql"}]}`},
				"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Sql/servers/sql/databases": {body: `{"value":[],"nextLink":"https://management.azure.com/db-page-two"}`},
				"/db-page-two": {status: status, body: `{"value":[]}`},
			}}
			var result collect.Result
			ok, _ := appendOrLog(t.Context(), &result, "sql", func() ([]asset.Asset, []asset.Edge, error) {
				return collectSQL(t.Context(), fakeCred{}, "sub", time.Now(), opts)
			})
			require.Equal(t, status == http.StatusOK, ok)
			require.Equal(t, status != http.StatusOK, result.Partial)
		})
	}
}
