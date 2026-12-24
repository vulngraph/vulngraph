package cypher

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The refusal names each referenced parameter once, in text order, and says
// nothing for a query with none ($ in a string or a comment is no reference).
func TestUnboundParameters(t *testing.T) {
	require.Contains(t, UnboundParameters("MATCH (a {id: $id}) RETURN a"), "references $id, but a caller-supplied query takes no parameter values, so it is missing")
	require.Contains(t, UnboundParameters("MATCH (s {id: $src}), (d {id: $dst}) WHERE s <> $src RETURN s"), "references $src, $dst, but a caller-supplied query takes no parameter values, so they are missing")
	require.Empty(t, UnboundParameters("MATCH (a) WHERE a.name = '$id' RETURN a // $x"))
	require.Empty(t, UnboundParameters("RETURN 'open"), "a lexing error is the parser's to report")
}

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

func TestParameters(t *testing.T) {
	got, err := Parameters("MATCH (a {id: $id})-[]->(b {id: $`dst id`}) WHERE a.x = $1 OR a.y = $id OR a.n = '$no' RETURN a // $no")
	require.NoError(t, err)
	require.Equal(t, []string{"id", "dst id", "1"}, got)
	got, err = Parameters("RETURN 1")
	require.NoError(t, err)
	require.Empty(t, got)
	_, err = Parameters("RETURN 'open")
	require.Error(t, err)
}
