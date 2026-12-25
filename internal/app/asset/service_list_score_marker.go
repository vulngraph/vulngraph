package asset

import (
	"context"
	"time"
)

// ScoreWriteMarker says when an asset's own stored score (assets.risk_score)
// may last have been rewritten. A sync writes it with the inventory (CIEM
// grades IAM principals inside the AWS sync), so the latest connector sync
// attempt is the marker. The risk tail orders by that score, so its cursor
// names the marker: a sync between pages re-orders the tail and the cursor
// reads cursor_stale rather than skip or repeat assets.
type ScoreWriteMarker interface {
	ScoresWrittenAt(ctx context.Context) (time.Time, error)
}

// WithScoreWriteMarker sets the marker the risk tail's cursor names. Without
// one the cursor names only the published risk, the ranking window and the
// correlation sweep.
func (l *Lister) WithScoreWriteMarker(m ScoreWriteMarker) *Lister { l.scores = m; return l }

// scoresWrittenAt is the marker, zero when none is wired.
func (l *Lister) scoresWrittenAt(ctx context.Context) (time.Time, error) {
	if l.scores == nil {
		return time.Time{}, nil
	}
	return l.scores.ScoresWrittenAt(ctx)
}
