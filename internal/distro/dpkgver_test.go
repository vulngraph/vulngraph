package distro

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCompareDpkg pins dpkg's ordering (Debian Policy 5.6.12, dpkg's
// verrevcmp). Every pair is also checked reversed, so each row asserts both
// directions.
func TestCompareDpkg(t *testing.T) {
	for _, tc := range []struct {
		name string
		a, b string
		want int
	}{
		{"equal", "1.0", "1.0", 0},
		{"numeric minor", "1.0", "1.1", -1},
		{"numeric not lexical", "1.10", "1.9", 1},
		{"leading zeros", "00012", "12", 0},
		{"leading zeros in a later run", "1.002", "1.2", 0},
		{"longer than int64", "99999999999999999999.1", "99999999999999999999.2", -1},
		{"extra component is newer", "1.0", "1.0.0", -1},

		// Tilde sorts before everything, the end of the string included.
		{"tilde before release", "1.0~rc1", "1.0", -1},
		{"tilde runs compare", "1.0~rc1", "1.0~rc2", -1},
		{"double tilde before single", "1.0~~", "1.0~", -1},
		{"tilde before letter", "1.0~a", "1.0a", -1},
		{"tilde in revision", "3.0.11-1~deb12u2", "3.0.11-1", -1},
		{"tilde in revision orders backports", "3.0.11-1~deb12u2", "3.0.11-1~deb12u1", 1},
		{"stable update below the unstable upload", "148.0.7778.167-1~deb12u1", "148.0.7778.167-1", -1},
		{"stable update above the older stable update", "148.0.7778.178-1~deb12u1", "148.0.7778.167-1~deb12u1", 1},
		{"upstream decides before a tilde revision", "148.0.7778.167-1~deb12u1", "149.0.7827.53-1~deb12u1", -1},
		{"bookworm before trixie suffix", "1.0-1~deb12u1", "1.0-1~deb13u1", -1},

		// Plus sorts after letters and after the end of the string.
		{"plus after end", "1.0", "1.0+deb12u1", -1},
		{"plus runs compare numerically", "2.31-13+deb11u5", "2.31-13+deb11u11", -1},
		{"plus after tilde", "1.0~deb12u1", "1.0+deb12u1", -1},
		{"plus after letter", "1.0a", "1.0+", -1},
		{"plus in upstream", "1.2+dfsg-1", "1.2-1", 1},
		{"letters before other punctuation", "1.2a", "1.2.1", -1},
		{"letter after end", "1.2a", "1.2", 1},
		{"letters compare by ASCII", "1.0a", "1.0b", -1},
		{"uppercase before lowercase", "1.0A", "1.0a", -1},
		{"dot after plus", "1.0+", "1.0.", -1},

		// Epoch: absent is 0, and it outranks the upstream version.
		{"epoch outranks upstream", "1:1.0", "2.0", 1},
		{"explicit zero epoch", "0:1.0", "1.0", 0},
		{"epoch compares numerically", "2:1.0", "10:0.1", -1},
		{"epoch with tilde revision", "1:148.0-1~deb12u1", "148.0-1", 1},
		{"colon in upstream after an epoch", "1:2.0:1-1", "1:2.0:0-1", 1},

		// Revision: after the LAST hyphen; absent sorts as empty.
		{"revision suffix", "1.0-1", "1.0-1ubuntu1", -1},
		{"revision numeric", "1.0-2", "1.0-10", -1},
		{"hyphen inside upstream", "1.0-beta-2", "1.0-beta-10", -1},
		{"no revision before revision 0", "1.0", "1.0-0", 0},
		{"no revision before revision 1", "1.0", "1.0-1", -1},
		{"upstream decides before revision", "1.1-1", "1.0-9", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, CompareDpkg(tc.a, tc.b), "%s vs %s", tc.a, tc.b)
			require.Equal(t, -tc.want, CompareDpkg(tc.b, tc.a), "%s vs %s (reversed)", tc.b, tc.a)
		})
	}
}

// TestCompareDpkgSortsAStableSeries sorts a Debian stable security series the
// way the archive orders it, every adjacent pair strictly increasing.
func TestCompareDpkgSortsAStableSeries(t *testing.T) {
	series := []string{
		"1.0~rc1-1",
		"1.0-1~deb12u1",
		"1.0-1",
		"1.0-1+deb12u1",
		"1.0-1+deb12u2",
		"1.0-1+deb12u10",
		"1.0-2~bpo12+1",
		"1.0-2",
		"1.0.1-1~deb12u1",
		"1.0.1-1",
		"1:0.1-1",
	}
	for i := 1; i < len(series); i++ {
		require.Equal(t, -1, CompareDpkg(series[i-1], series[i]), "%s < %s", series[i-1], series[i])
	}
}
