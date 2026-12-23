package correlate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// An enabled CloudFront distribution is an internet entry point by design and
// grades possible (WAF and origin access are not read); a disabled one serves
// nothing and gets no edge.
func TestInternetReachability_CloudFrontDistribution(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "cf/enabled", Type: "cloudfront_distribution", Metadata: map[string]string{"enabled": "true", "public": "true", "public_access": asset.PublicAccessPossible}},
		{ID: "cf/disabled", Type: "cloudfront_distribution", Metadata: map[string]string{"enabled": "false", "public": "false", "public_access": asset.PublicAccessNone}},
	})
	tier := map[string]string{}
	for _, e := range (InternetReachability{}).Correlate(g) {
		tier[e.SrcID] = e.Properties[asset.EdgePropPublicAccess]
	}
	require.Equal(t, map[string]string{"cf/enabled": asset.PublicAccessPossible}, tier)
	require.Contains(t, (InternetReachability{}).InterestedIn(), "cloudfront_distribution")
}
