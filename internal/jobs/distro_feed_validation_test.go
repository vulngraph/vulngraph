package jobs

import (
	"context"
	"strings"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/distro"
	"github.com/vulngraph/vulngraph/internal/intel/updateinfo"
)

type parsedDistroFeed string

func (f parsedDistroFeed) Fetch(context.Context, updateinfo.Source) ([]updateinfo.Advisory, error) {
	return updateinfo.Parse(strings.NewReader(string(f)))
}

func TestMalformedDistroFeedCannotResolveFindings(t *testing.T) {
	for _, body := range []string{`<updates/>`, `<html>unavailable</html>`, `<updates><update type="security"><id>ALAS-1</id></update></updates>`} {
		t.Run(body, func(t *testing.T) {
			purl := "pkg:rpm/amazon/openssl-libs@1.0"
			store := &fakeFindingStore{list: []finding.Finding{{ID: "open", Source: "supply_chain", ResourceID: purl,
				CheckID: "CVE-2026-54874", Metadata: map[string]string{"advisory_source": distro.SourceALAS}}}}
			worker := distroWorker(parsedDistroFeed(body), store, pkgAsset(purl, "Amazon Linux:2023", "openssl-libs", "1.0"))
			err := worker.Work(t.Context(), &river.Job[RefreshDistroAdvisoriesArgs]{})
			if body == `<updates/>` {
				require.NoError(t, err)
				require.Equal(t, finding.ReasonFixed, store.reasons["open"])
			} else {
				require.Error(t, err)
				require.Empty(t, store.resolved)
			}
		})
	}
}
