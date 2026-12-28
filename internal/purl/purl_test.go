package purl

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWithoutDistro(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		had      bool
	}{
		{"pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1?distro=debian-12", "pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1", true},
		{"pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1", "pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1", false},
		{"pkg:rpm/amazon/openssl@1:1.0.2k?arch=x86_64&distro=amazon-2", "pkg:rpm/amazon/openssl@1:1.0.2k?arch=x86_64", true},
		{"pkg:rpm/amazon/openssl@1:1.0.2k?arch=x86_64", "pkg:rpm/amazon/openssl@1:1.0.2k?arch=x86_64", false},
		{"pkg:npm/lodash@4.17.21", "pkg:npm/lodash@4.17.21", false},
	} {
		got, had := WithoutDistro(tc.in)
		require.Equal(t, tc.want, got, tc.in)
		require.Equal(t, tc.had, had, tc.in)
	}
}
