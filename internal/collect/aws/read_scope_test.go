package aws

import (
	"os"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The global services scope stamps what it lists; everything else the sweep
// returns is read by its region's scope. A region a sync leaves out is unread
// only for the latter: a globally listed S3 bucket there is read every sweep.
func TestReadScope_StampsWhichScopeReadEachAsset(t *testing.T) {
	assets := append(globalScope([]asset.Asset{{ID: "bucket", Type: "s3_bucket", Region: "eu-west-1"}}),
		asset.Asset{ID: "db", Type: "rds_instance", Region: "eu-west-1", Metadata: map[string]string{"engine": "postgres"}})
	stampRegionScope(assets)
	require.Equal(t, asset.ReadScopeGlobal, assets[0].Metadata[asset.MetaReadScope])
	require.Equal(t, asset.ReadScopeRegion, assets[1].Metadata[asset.MetaReadScope])
	require.Equal(t, "postgres", assets[1].Metadata["engine"])
}

// Every asset collectGlobalServices returns passes through globalScope: one
// appended raw would read as region-scoped, so a deleted bucket in a region
// the sync leaves out would linger as unread for the TTL.
func TestGlobalServicesStampEveryAsset(t *testing.T) {
	src, err := os.ReadFile("globalservices.go")
	require.NoError(t, err)
	appends := regexp.MustCompile(`result\.Assets = append\(result\.Assets, ([^\n]*)\)`).FindAllStringSubmatch(string(src), -1)
	require.NotEmpty(t, appends, "the scan found no appends: it is broken")
	for _, m := range appends {
		require.Regexp(t, `^globalScope\(`, m[1], "an asset the global scope lists is not stamped: %s", m[0])
	}
	sweep, err := os.ReadFile("scoped.go")
	require.NoError(t, err)
	require.Contains(t, string(sweep), "\tstampRegionScope(result.Assets)",
		"the sweep stamps what its region scopes read: an unstamped row in a left-out region is swept as unseen")
}
