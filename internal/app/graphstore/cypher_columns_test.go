package graphstore

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeRows struct {
	cols []string
	rows [][]any
	next int
}

func (f *fakeRows) Columns() []string { return f.cols }
func (f *fakeRows) HasNext() bool     { return f.next < len(f.rows) }
func (f *fakeRows) Close()            {}
func (f *fakeRows) Next() ([]any, error) {
	r := f.rows[f.next]
	f.next++
	return r, nil
}

type fakeQuerier struct {
	GraphQuerier
	res ResultRows
}

func (q fakeQuerier) QueryUntrusted(string, ResultBudget) (ResultRows, error) { return q.res, nil }

func TestExecCypher_ColumnsKeepReturnOrder(t *testing.T) {
	q := fakeQuerier{res: &fakeRows{
		cols: []string{"t", "c"},
		rows: [][]any{{"s3_bucket", int64(4)}, {"ec2_instance", int64(2)}},
	}}

	res, err := execCypher(q, "MATCH (n) RETURN n.type AS t, count(n) AS c", QueryBudget{MaxNodes: 100, MaxEdges: 100})

	require.NoError(t, err)
	assert.Equal(t, []string{"t", "c"}, res.Columns)
	require.Len(t, res.Rows, 2)
	assert.Equal(t, int64(4), res.Rows[0]["c"])
}
