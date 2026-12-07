package checks

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestOCIBucketAccessModes(t *testing.T) {
	check, ok := Default().ByID("oci-bucket-public-read")
	require.True(t, ok)
	for mode, want := range map[string]bool{"ObjectRead": true, "ObjectReadWithoutList": true, "NoPublicAccess": false, "": false, "Unknown": false} {
		t.Run(mode, func(t *testing.T) {
			require.Equal(t, want, check.Violates(asset.Asset{Metadata: map[string]string{"public_access_type": mode}}))
		})
	}
}
