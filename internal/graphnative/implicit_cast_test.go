package graphnative

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// An implicit cast to a narrower numeric type rounds and range-checks as
// CAST does, and LIST_POSITION compares numbers at their common type, as
// LIST_CONTAINS does. LIST_SUM and LIST_PRODUCT of a FLOAT list stay FLOAT.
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
		{"RETURN abs(CAST(-2147483647 AS INT32))", "int32(2147483647)"},
		// A DOUBLE is range-checked against the target itself, not INT64.
		{"RETURN CAST(1e19 AS UINT64)", "uint64(10000000000000000000)"},
		{"RETURN CAST(1.8446744073709550e19 AS UINT64)", "uint64(18446744073709549568)"},
		{"RETURN CAST(1e30 AS INT128)", "int128(1000000000000000019884624838656)"},
		{"RETURN CAST(-1.7014118346046923e38 AS INT128)", "int128(-170141183460469231731687303715884105728)"},
		{"RETURN CAST(2.5 AS UINT64)", "uint64(2)"},
		{"RETURN CAST(3.5 AS INT128)", "int128(4)"},
		{"RETURN CAST(0.4 AS UINT64)", "uint64(0)"},
		{"RETURN CAST(127.4 AS INT8)", "int8(127)"},
		{"RETURN CAST(CAST(5 AS INT128) AS INT8)", "int8(5)"},
		{"RETURN list_sum([CAST(1.5 AS FLOAT), CAST(2.25 AS FLOAT)])", "float32(3.75)"},
		{"RETURN list_product([CAST(1.5 AS FLOAT), CAST(2.5 AS FLOAT)])", "float32(3.75)"},
		{"RETURN list_sum([1.5, 2.25])", "float64(3.75)"},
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
		"RETURN abs(CAST(-2147483648 AS INT32))",
		// Below the minimum overflows before rounding, as the engine does.
		"RETURN CAST(-0.5 AS UINT64)",
		"RETURN CAST(-128.5 AS INT8)",
		// The engine wraps these; a wrapped number is not a measurement.
		"RETURN CAST(127.5 AS INT8)",
		"RETURN CAST(255.5 AS UINT8)",
		// BOOL has no integer cast.
		"RETURN CAST(true AS INT8)",
		"RETURN CAST(false AS INT64)",
		"RETURN CAST(true AS UINT64)",
		"RETURN CAST(true AS INT128)",
	} {
		r := run(t, cat, snap, q, nil)
		if assert.NotNil(t, r.err, q) {
			assert.Equal(t, ClassRuntime, r.err.Class, q)
		}
	}

	// An overflow names the cast's own target type.
	for q, want := range map[string]string{
		"RETURN CAST(1e19 AS INT8)":                                  "Value 1e+19 is not within INT8 range",
		"RETURN CAST(128.0 AS INT8)":                                 "Value 128 is not within INT8 range",
		"RETURN CAST(1.8446744073709552e19 AS UINT64)":               "Value 1.8446744073709552e+19 is not within UINT64 range",
		"RETURN CAST(-1.0 AS UINT64)":                                "Value -1 is not within UINT64 range",
		"RETURN CAST(1.7014118346046923e38 AS INT128)":               "Value 1.7014118346046923e+38 is not within INT128 range",
		"RETURN CAST(1e30 AS INT64)":                                 "Value 1e+30 is not within INT64 range",
		"RETURN CAST(CAST(18446744073709551615 AS UINT64) AS INT64)": "Value 18446744073709551615 is not within INT64 range",
	} {
		r := run(t, cat, snap, q, nil)
		if assert.NotNil(t, r.err, q) {
			assert.Equal(t, ClassRuntime, r.err.Class, q)
			assert.Contains(t, r.err.Message, want, q)
		}
	}
}
