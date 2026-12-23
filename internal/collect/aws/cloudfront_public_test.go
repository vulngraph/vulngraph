package aws

import (
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestDistributionAssetPublicOnlyWhenEnabled(t *testing.T) {
	for _, tc := range []struct {
		enabled    bool
		wantPublic string
		wantTier   string
	}{
		{true, "true", asset.PublicAccessPossible},
		{false, "false", asset.PublicAccessNone},
	} {
		d := dist("E1", []cftypes.Origin{s3Orig("o", "b.s3.amazonaws.com", "")}, cftypes.ViewerProtocolPolicyRedirectToHttps)
		d.Enabled = awssdk.Bool(tc.enabled)
		m := distributionAsset(d, "111122223333", time.Now()).Metadata
		require.Equal(t, tc.wantPublic, m["public"], "enabled=%t", tc.enabled)
		require.Equal(t, tc.wantTier, m["public_access"], "enabled=%t", tc.enabled)
	}
}
