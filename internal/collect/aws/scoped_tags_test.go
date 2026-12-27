package aws

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// A bucket the global scope listed in a region no part read has no tag
// listing behind it: its tags are unknown, never read as untagged.
func TestJoinMarksTagsUnknownInAnUnreadRegion(t *testing.T) {
	carry, err := json.Marshal(partCarry{Now: time.Now(), AccountID: "123456789012"})
	require.NoError(t, err)
	global := collect.Part{Scopes: []string{globalServicesScope}, Carry: carry, Result: collect.Result{Assets: []asset.Asset{
		{ID: "bucket-r3", Type: "s3_bucket", Provider: asset.ProviderAWS, Region: "r3", Metadata: map[string]string{}},
	}}}
	res, err := splitEstate().Join(t.Context(), splitCfg, []collect.Part{global}, []string{"r3"})
	require.NoError(t, err)
	for _, a := range res.Assets {
		if a.ID == "bucket-r3" {
			assert.Equal(t, "true", a.Metadata[asset.MetaTagsUnknown])
			return
		}
	}
	t.Fatal("the bucket is missing from the joined sweep")
}
