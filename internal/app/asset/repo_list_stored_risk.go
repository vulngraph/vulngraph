package asset

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The stored-risk order (SortStoredRisk) is the tail of the risk ranking: the
// assets past its window, ordered by the finding risk the last correlation
// sweep published (asset_finding_risk, its pinned generation), highest first,
// and an asset with no published risk last, so an unknown score never sits
// among the measured ones. It pages by offset, like the ranking it continues.

// storedRiskOf is the pinned generation's finding risk per asset, under
// column names the key select's own columns do not share, so its unqualified
// predicates still name the asset.
const storedRiskOf = `SELECT id AS risk_id, max(risk_score) AS stored_risk FROM asset_finding_risk
 WHERE id!='' AND (generation,digest)=(SELECT max((generation,digest)) FROM asset_finding_risk WHERE id='' AND pinned=1)
 GROUP BY id`

// storedRiskOrder orders the key select; selectAssetPageByStoredRisk orders
// the hydrated page the same way.
const storedRiskOrder = " ORDER BY stored_risk DESC, (risk_id = '') ASC, last_seen DESC, id ASC"

const selectAssetPageByStoredRisk = selectHydratedAssets + ` ORDER BY r.risk_score DESC,(r.id='') ASC,last_seen DESC,a.id ASC`

// storedRiskKeys is the key select over from (its version column named
// version) joined to the published risk.
func storedRiskKeys(version, from string) string {
	src := from + " AS k"
	if from == "assets FINAL" {
		src = "assets AS k FINAL"
	}
	return "SELECT k.type, k.id, k." + version + " FROM " + src + " LEFT JOIN (" + storedRiskOf + ") AS r ON r.risk_id = k.id"
}

// MaxStoredRiskOffset bounds how deep the stored-risk tail pages: every page
// sorts the whole matching set, so a deeper offset is refused rather than
// sorted for (ErrCursorTooDeep), and the caller narrows the filters instead.
const MaxStoredRiskOffset = 10000

// ErrCursorTooDeep: a stored-risk cursor past MaxStoredRiskOffset.
var ErrCursorTooDeep = errors.New("asset: cursor too deep")

// CursorTooDeepDetail is the problem detail of ErrCursorTooDeep.
var CursorTooDeepDetail = fmt.Sprintf("cursor too deep: the risk order lists at most %d assets past its ranking; narrow the filters", MaxStoredRiskOffset)

// decodeOffsetCursor reads a stored-risk key cursor: the rows already listed.
func decodeOffsetCursor(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(cursor)
	switch {
	case err != nil || n < 0:
		return 0, ErrBadCursor
	case n > MaxStoredRiskOffset:
		return 0, ErrCursorTooDeep
	}
	return n, nil
}

// The stored-risk tail's page cursor is "<generation digest>@<offset>": the
// risk generation its order was read under, and the rows listed. A sweep
// that publishes a new generation between pages re-orders the tail, so a
// cursor cut under another digest is ErrCursorStale, never a resume that
// skips or repeats rows.

func encodeStoredRiskCursor(digest, offset string) string { return digest + "@" + offset }

// resumeStoredRisk returns the key cursor inner resumes, under digest.
func resumeStoredRisk(inner, digest string) (string, error) {
	if inner == "" {
		return "", nil
	}
	at := strings.LastIndex(inner, "@")
	if at < 0 {
		return "", ErrBadCursor
	}
	if inner[:at] != digest {
		return "", ErrCursorStale
	}
	return inner[at+1:], nil
}
