package imagevuln

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// An Amazon Linux 2 image read "OS packages ... are not CVE-matched
// (eol_distro)" while its packages panel listed ALAS2-matched CVEs: an
// end-of-life release's packages are still matched against every advisory
// published before its end. Its finding says it gets no new advisories; every
// other gap still says its packages are not matched.
func TestOSCoverageFinding_EOLReleaseIsMatchedUpToItsEnd(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	eol := osCoverageFinding("img", "linear-bot:1.0.15", "Amazon Linux:2", asset.CVEGapEOLDistro, "", now)
	require.NotContains(t, eol.Title, "not CVE-matched")
	require.Equal(t, "OS packages of linear-bot:1.0.15 get no new advisories: Amazon Linux:2 is past end of life (eol_distro)", eol.Title)
	require.Contains(t, eol.Description, "matched only against the advisories published before then")
	require.NotContains(t, eol.Description, "cannot be matched")

	unread := osCoverageFinding("img", "web:1", "Red Hat:9", asset.CVEGapPackageDBUnread, "rpmdb corrupt", now)
	require.Equal(t, "OS packages of web:1 are not CVE-matched (package_db_unread)", unread.Title)
	require.Contains(t, unread.Description, "absence of matching")
}
