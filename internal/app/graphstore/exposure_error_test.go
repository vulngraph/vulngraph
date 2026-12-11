package graphstore

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExposureQueryFailureCannotMeanNotExposed(t *testing.T) {
	svc, err := Open("", 64, 0, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	exposed, err := svc.IsExposedEdge(t.Context(), "missing")
	require.NoError(t, err, "an observed empty edge set is valid")
	require.False(t, exposed)
	conn, err := svc.db.(*ladybugDB).newWriteConn()
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, runQuery(conn, "CREATE (:Asset {id: 'visible'}), (:Asset {id: 'internet'})"))
	require.NoError(t, runQuery(conn, "MATCH (a:Asset {id: 'visible'}), (b:Asset {id: 'internet'}) CREATE (a)-[:ExposedToInternet]->(b)"))
	exposed, err = svc.IsExposedEdge(t.Context(), "visible")
	require.NoError(t, err)
	require.True(t, exposed)
	require.NoError(t, runQuery(conn, "DROP TABLE ExposedToInternet"))
	_, err = svc.IsExposedEdge(t.Context(), "missing")
	require.Error(t, err, "an unavailable relation is not an observed absence of exposure")
}
