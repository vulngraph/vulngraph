package cypher

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStringLiterals(t *testing.T) {
	q := "MATCH (a {id: 'x\\'1'}) // 'not a literal'\nWHERE a.`it's` = \"y\" RETURN 'z'"
	lits, err := StringLiterals(q)
	require.NoError(t, err)
	require.Len(t, lits, 3)
	require.Equal(t, []string{"x'1", "y", "z"}, []string{lits[0].Value, lits[1].Value, lits[2].Value})
	require.Equal(t, `'x\'1'`, q[lits[0].Start:lits[0].End])
	require.Equal(t, `"y"`, q[lits[1].Start:lits[1].End])

	_, err = StringLiterals("RETURN 'open")
	require.Error(t, err)
}
