package asset

import (
	"strconv"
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

// decodeOffsetCursor reads a stored-risk cursor: the rows already listed.
func decodeOffsetCursor(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(cursor)
	if err != nil || n < 0 {
		return 0, ErrBadCursor
	}
	return n, nil
}
