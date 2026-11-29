package updateinfo

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIncompleteUpdateinfoCannotBeAnEmptyFeed(t *testing.T) {
	for _, body := range []string{
		"", "plain error text", "<html><body>unavailable</body></html>", "<updates/><updates/>",
		`<updates><update type="security"><pkglist><collection><package name="openssl" version="2" arch="x86_64"/></collection></pkglist></update></updates>`,
		`<updates><update type="security"><id>ALAS-1</id></update></updates>`,
		`<updates><update type="security"><id>ALAS-1</id><pkglist><collection><package name="openssl" arch="x86_64"/></collection></pkglist></update></updates>`,
		`<updates><update type="security"><id>ALAS-1</id><pkglist><collection><package version="2" arch="x86_64"/></collection></pkglist></update></updates>`,
	} {
		t.Run(body, func(t *testing.T) {
			_, err := Parse(strings.NewReader(body))
			require.Error(t, err, "an unread security advisory cannot authorize finding closure")
		})
	}
	for _, body := range []string{`<updates/>`, `<updates><update type="bugfix"><id>NONSECURITY</id></update></updates>`} {
		advs, err := Parse(strings.NewReader(body))
		require.NoError(t, err)
		require.Empty(t, advs)
	}
}
