package jobs

import (
	"context"
	"fmt"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

// A registry artifact that is not a container image (an attestation manifest,
// a Helm chart) is not a failed scan: no failure record, no backoff, no
// scan-failed finding, and the sweep is not reported as having scanned nothing.
// The cursor settles it, so it is not re-pulled on every sweep, and the
// scan-failed finding an older sweep opened on it is closed.
func TestImageVulnWorker_NonImageArtifactIsSkippedNotFailed(t *testing.T) {
	stale := finding.Finding{ID: imagevuln.ScanFailedFindingID("sha256:att")}
	findings := &fakeFindingStore{list: []finding.Finding{stale}}
	cursor := &fakeCursor{}
	w := &ImageVulnWorker{
		scanner: &scriptedImageScanner{errs: map[string]error{
			"sha256:att": fmt.Errorf("ScanImage: open image: %w", imagevuln.ErrNotContainerImage),
		}},
		edges:  &fakeImageEdges{running: map[string]bool{"image/sha256:att": true}},
		images: &fakeImageStore{imgs: imageAssets("sha256:att")},
		assets: &fakeIngester{}, findings: findings, cursor: cursor,
	}

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))

	require.Empty(t, cursor.failed, "a skipped artifact is not a failed attempt, so it never backs off")
	require.Empty(t, findings.recorded, "no scan-failed or coverage finding claims it was unreadable")
	require.Equal(t, []string{"sha256:att"}, cursor.marked, "settled in the cursor so it is not re-pulled every sweep")
	require.Len(t, findings.resolved, 1)
	require.Equal(t, stale.ID, findings.resolved[0].ID)
	require.Equal(t, finding.ReasonProviderClosed, findings.reasons[stale.ID], "it was never fixed")
}

// The skip is for positively identified artifacts only: any other scan error,
// including one on the same sweep, is still a failure with its finding.
func TestImageVulnWorker_OtherErrorsStillFailAlongsideSkips(t *testing.T) {
	findings := &fakeFindingStore{}
	cursor := &fakeCursor{}
	w := &ImageVulnWorker{
		scanner: &scriptedImageScanner{errs: map[string]error{
			"sha256:att":     fmt.Errorf("ScanImage: %w", imagevuln.ErrNotContainerImage),
			"sha256:corrupt": fmt.Errorf("ScanImage: corrupt layer: unexpected EOF"),
		}},
		edges:  &fakeImageEdges{running: map[string]bool{"image/sha256:att": true, "image/sha256:corrupt": true}},
		images: &fakeImageStore{imgs: imageAssets("sha256:att", "sha256:corrupt")},
		assets: &fakeIngester{}, findings: findings, cursor: cursor,
	}

	_ = w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{})

	require.Len(t, cursor.failed, 1)
	require.Equal(t, "sha256:corrupt", cursor.failed[0].digest)
	require.Len(t, findings.recorded, 1)
	require.Equal(t, imagevuln.ScanFailedFindingID("sha256:corrupt"), findings.recorded[0].ID)
}
