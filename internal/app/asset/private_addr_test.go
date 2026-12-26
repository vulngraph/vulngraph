package asset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPrivateAddrIndex(t *testing.T) {
	var x PrivateAddrIndex
	x.Add("i-a", "111111111111", "vpc-0a", "10.0.0.4", "10.0.0.4, 10.0.0.21,bogus", "10.0.2.16/28,nope")
	x.Add("i-b", "111111111111", "vpc-0a", "10.0.0.5", "", "")
	x.Add("i-novpc", "111111111111", "", "10.0.0.9", "", "")
	x.Add("i-other", "222222222222", "vpc-0a", "10.0.0.21", "", "")

	for _, tc := range []struct {
		account, vpc, ip string
		want             []string
	}{
		{"111111111111", "vpc-0a", "10.0.0.4", []string{"i-a"}},
		{"111111111111", "vpc-0a", "10.0.0.21", []string{"i-a"}},
		{"111111111111", "vpc-0a", "10.0.2.30", []string{"i-a"}},
		{"111111111111", "vpc-0a", "10.0.2.32", nil},
		{"111111111111", "vpc-0a", "10.0.0.5", []string{"i-b"}},
		{"111111111111", "vpc-0b", "10.0.0.4", nil},
		{"111111111111", "", "10.0.0.9", nil},
		{"222222222222", "vpc-0a", "10.0.0.21", []string{"i-other"}},
		{"111111111111", "vpc-0a", "not-an-ip", nil},
	} {
		require.Equal(t, tc.want, x.Owners(tc.account, tc.vpc, tc.ip), "%s/%s/%s", tc.account, tc.vpc, tc.ip)
	}
}
