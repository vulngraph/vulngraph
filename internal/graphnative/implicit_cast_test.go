package graphnative

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// An implicit cast to a narrower numeric type rounds and range-checks as
// CAST does, and LIST_POSITION compares numbers at their common type, as
// LIST_CONTAINS does.
func TestImplicitNumericCasts(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	for _, tc := range []struct{ q, want string }{
		{"RETURN factorial(5.0)", "int64(120)"},
		{"RETURN factorial(4.6)", "int64(120)"},
		{"RETURN list_position([0,1,2], 2.0)", "int64(3)"},
		{"RETURN list_position([0,1,2], 2.5)", "int64(0)"},
		{"RETURN list_position([0,1,2], 0.7)", "int64(0)"},
		{"RETURN list_position([CAST(1 AS INT8)], 257)", "int64(0)"},
		{"RETURN list_position([CAST(1 AS INT32)], 4294967297)", "int64(0)"},
		{"RETURN list_position([1.5, 2.0], 2)", "int64(2)"},
		{"RETURN list_position(['a','b'], 'b')", "int64(2)"},
		{"RETURN lpad('abc', 5.0, 'x')", "string(xxabc)"},
		{"RETURN repeat('ab', 3.0)", "string(ababab)"},
		{"RETURN left('abcdef', 2.0)", "string(ab)"},
		{"RETURN substring('abcdef', 2.0, 3.0)", "string(bcd)"},
		{"RETURN [1,2,3,4][1.0:3.0]", "[int64(1),int64(2),int64(3)]"},
		{"RETURN range(1.0, 3.0)", "[int64(1),int64(2),int64(3)]"},
		{"RETURN round(2.567, 1.0)", "float64(2.6)"},
		{"RETURN CAST(CAST(2.5 AS FLOAT) AS INT64)", "int64(2)"},
		{"RETURN CAST(CAST(7.6 AS FLOAT) AS INT8)", "int8(8)"},
		{"RETURN abs(CAST(-2.5 AS FLOAT))", "float32(2.5)"},
		{"RETURN abs(CAST(-5 AS INT8))", "int8(5)"},
		{"RETURN abs(CAST(-7 AS INT128))", "int128(7)"},
		{"RETURN abs(CAST(18446744073709551615 AS UINT64))", "uint64(18446744073709551615)"},
	} {
		r := run(t, cat, snap, tc.q, nil)
		if assert.Nil(t, r.err, tc.q) {
			assert.Equal(t, []string{tc.want}, r.rows, tc.q)
		}
	}

	for _, q := range []string{
		"RETURN CAST(1e30 AS INT64)",
		"RETURN CAST(9.3e18 AS INT64)",
		"RETURN -9223372036854775808 / -1",
		"RETURN abs(-9223372036854775808)",
		"RETURN abs(CAST(-128 AS INT8))",
	} {
		r := run(t, cat, snap, q, nil)
		if assert.NotNil(t, r.err, q) {
			assert.Equal(t, ClassRuntime, r.err.Class, q)
		}
	}
}
