package github

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParsePurlExactVersions(t *testing.T) {
	for _, version := range []string{"%5E8.3.8", "^25.18.1", "~1.2.3", ">=14.2", "13", "v13", "14.2", "v14.2", "14.x", "1.2.X", "workspace:*", "latest", "%ZZ"} {
		t.Run(version, func(t *testing.T) {
			_, ok := parsePurl("pkg:npm/example@" + version)
			require.False(t, ok)
		})
	}
	for _, tc := range []struct{ purl, version string }{
		{"pkg:npm/example@15.5.9", "15.5.9"},
		{"pkg:npm/example@1.2.3-rc.1", "1.2.3-rc.1"},
		{"pkg:npm/example@1.2.3%2Bbuild", "1.2.3+build"},
		{"pkg:pypi/example@2024.1", "2024.1"},
		{"pkg:golang/example.com/m@v0.0.0-20220906165146-f3363e06e74c", "v0.0.0-20220906165146-f3363e06e74c"},
	} {
		got, ok := parsePurl(tc.purl)
		require.True(t, ok, tc.purl)
		require.Equal(t, tc.version, got.Version)
	}
}
