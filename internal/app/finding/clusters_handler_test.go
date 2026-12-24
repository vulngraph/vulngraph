package finding

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A cluster shows a fix only when every instance carries it: the highest-scored
// instance's "no fixed version identified" must not stand as the group's fix
// beside an instance that names an upgrade.
func TestNewClustersResponse_FixOnlyWhenInstancesAgree(t *testing.T) {
	cases := []struct {
		name        string
		cluster     Cluster
		wantFix     string
		wantDiffers bool
	}{
		{"one shared fix", Cluster{Remediation: "Upgrade libbrotli1", Remediations: 1}, "Upgrade libbrotli1", false},
		{"fixes differ", Cluster{Remediation: "No fixed version identified for this package release", Remediations: 2}, "", true},
		{"no fix on any instance", Cluster{Remediations: 1}, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := NewClustersResponse([]Cluster{c.cluster}, 1).Items[0]
			assert.Equal(t, c.wantFix, got.Remediation)
			assert.Equal(t, c.wantDiffers, got.RemediationDiffers)
		})
	}
}
