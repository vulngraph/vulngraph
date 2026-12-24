package checks

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// An Azure NSG is a security_group too, but the AWS rules do not read it: an
// NSG allowing SSH from * is not "clean", and one denying 0.0.0.0/0 is not
// "open". SGWorldOpen never grades one.
func TestSGWorldOpen_OnlyGradesAWSGroups(t *testing.T) {
	nsg := sg(`[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"],"access":"deny"}]`)
	nsg.Provider = asset.ProviderAzure
	require.False(t, SGWorldOpen(nsg))
}

func sg(ingress string) asset.Asset {
	return asset.Asset{ID: "sg-1", Name: "web", Type: "security_group", Provider: asset.ProviderAWS,
		Metadata: map[string]string{"ingress": ingress}}
}

// SGWorldOpen is the union of the world-open ingress checks, so it agrees
// with the posture findings group for group.
func TestSGWorldOpen_MatchesTheWorldOpenChecks(t *testing.T) {
	for name, tc := range map[string]struct {
		ingress string
		want    bool
	}{
		"ssh from anywhere":      {`[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]`, true},
		"every port, ipv6":       {`[{"protocol":"-1","from_port":0,"to_port":0,"cidrs":["::/0"]}]`, true},
		"mongo from anywhere":    {`[{"protocol":"tcp","from_port":27017,"to_port":27017,"cidrs":["0.0.0.0/0"]}]`, true},
		"a custom port":          {`[{"protocol":"tcp","from_port":8080,"to_port":8080,"cidrs":["0.0.0.0/0"]}]`, true},
		"https only":             {`[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`, false},
		"ssh from a office cidr": {`[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["198.51.100.0/24"]}]`, false},
		"ingress not read":       {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			a := sg(tc.ingress)
			require.Equal(t, tc.want, SGWorldOpen(a))
			fired := false
			for _, c := range sgWorldOpenChecks {
				fired = fired || c.Violates(a)
			}
			require.Equal(t, fired, SGWorldOpen(a))
		})
	}
}
