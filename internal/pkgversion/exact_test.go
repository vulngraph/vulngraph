package pkgversion

import "testing"

func TestExact(t *testing.T) {
	for _, tc := range []struct {
		eco, version string
		want         bool
	}{
		{"npm", "^8.3.8", false}, {"npm", "~1.2.3", false}, {"npm", ">=14.2", false},
		{"npm", "13", false}, {"npm", "14.2", false}, {"npm", "14.x", false},
		{"npm", "workspace:*", false}, {"npm", "1.2.3", true}, {"npm", "1.2.3+build", true},
		{"Go", "v0.0.0-20220906165146-f3363e06e74c", true},
		{"Debian:12", "1.0.9-2+b6~deb12u1", true}, {"Ubuntu:24.04", "6.17.0-1019.19~24.04.1", true},
		{"Alpine:v3.19", "1.1.0-r0", true}, {"Debian:12", "1.1.0-2+b7", true},
		{"PyPI", "2024.1", true}, {"PyPI", "2.0", true}, {"PyPI", "~=2.0", false},
		{"Maven", "[1.0,2.0)", false}, {"NuGet", "1.2", true}, {"Packagist", "~1.2", false},
		{"npm", "1.2.3-rc.1", true}, {"npm", "1.2.3~rc", false}, {"npm", "1.2.3 - 2.0.0", false},
	} {
		if got := IsExact(tc.eco, tc.version); got != tc.want {
			t.Errorf("IsExact(%q, %q) = %v, want %v", tc.eco, tc.version, got, tc.want)
		}
	}
}
