package graphnative

import (
	"cmp"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// queryError is a failure raised while a plan runs. The executor panics with
// it from deep inside expression evaluation and recovers once, in run, so
// the evaluators stay plain functions of their inputs.
type queryError struct{ err *Error }

func fail(class Class, format string, args ...any) {
	panic(queryError{newError(class, format, args...)})
}

// toFloat widens a numeric value.
func toFloat(v any) float64 {
	switch n := v.(type) {
	case int32:
		return float64(n)
	case int64:
		return float64(n)
	case *big.Int:
		f, _ := new(big.Float).SetInt(n).Float64()
		return f
	case float64:
		return n
	}
	return math.NaN()
}

// toBig widens an integer value.
func toBig(v any) *big.Int {
	switch n := v.(type) {
	case int32:
		return big.NewInt(int64(n))
	case int64:
		return big.NewInt(n)
	case *big.Int:
		return n
	}
	return nil
}

// castString converts a string to the numeric kind it is compared or
// combined with: Ladybug's implicit STRING cast, which fails at run time on
// a value that does not parse.
func castString(s string, to kind) any {
	t := strings.TrimSpace(s)
	switch to {
	case tDouble:
		f, err := strconv.ParseFloat(t, 64)
		if err != nil {
			fail(ClassRuntime, "Conversion exception: Cast failed. Could not convert \"%s\" to DOUBLE.", s)
		}
		return f
	case tBool:
		switch strings.ToLower(t) {
		case "true":
			return true
		case "false":
			return false
		}
		fail(ClassRuntime, "Conversion exception: Cast failed. Could not convert \"%s\" to BOOL.", s)
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil {
		fail(ClassRuntime, "Conversion exception: Cast failed. Could not convert \"%s\" to INT64.", s)
	}
	if to == tInt32 {
		if n < math.MinInt32 || n > math.MaxInt32 {
			fail(ClassRuntime, "Conversion exception: Cast failed. Could not convert \"%s\" to INT32.", s)
		}
		return int32(n)
	}
	return n
}

// coerce applies the implicit cast between a string and a numeric or bool
// operand, so the pair can be compared.
func coerce(a, b any) (any, any) {
	ka, kb := kindOf(a), kindOf(b)
	if ka == tString && kb.temporal() {
		return castValue(a, kb), b
	}
	if kb == tString && ka.temporal() {
		return a, castValue(b, ka)
	}
	if ka == tString && (kb.numeric() || kb == tBool) {
		return castString(a.(string), kb), b
	}
	if kb == tString && (ka.numeric() || ka == tBool) {
		return a, castString(b.(string), ka)
	}
	return a, b
}

// compareValues orders two non-NULL values of compatible kinds. ok is false
// when they cannot be compared.
func compareValues(a, b any) (c int, ok bool) {
	ka, kb := kindOf(a), kindOf(b)
	switch {
	case ka.numeric() && kb.numeric():
		return compareNumbers(a, b, numericJoin(ka, kb)), true
	case ka == tDate && kb == tTimestamp:
		return cmp.Compare(a.(dateVal).ts(), b.(tsVal)), true
	case ka == tTimestamp && kb == tDate:
		return cmp.Compare(a.(tsVal), b.(dateVal).ts()), true
	case ka != kb:
		return 0, false
	}
	switch x := a.(type) {
	case dateVal:
		return cmp.Compare(x, b.(dateVal)), true
	case tsVal:
		return cmp.Compare(x, b.(tsVal)), true
	case intervalVal:
		am, ad, au := x.normalized()
		bm, bd, bu := b.(intervalVal).normalized()
		return cmp.Or(cmp.Compare(am, bm), cmp.Compare(ad, bd), cmp.Compare(au, bu)), true
	case bool:
		y := b.(bool)
		if x == y {
			return 0, true
		}
		if !x {
			return -1, true
		}
		return 1, true
	case string:
		return strings.Compare(x, b.(string)), true
	case nodeRef:
		y := b.(nodeRef)
		return cmp.Or(cmp.Compare(x.t, y.t), cmp.Compare(x.row, y.row)), true
	case relRef:
		y := b.(relRef)
		return cmp.Or(cmp.Compare(x.t, y.t), cmp.Compare(x.edge, y.edge)), true
	case []any:
		y := b.([]any)
		for i := 0; i < len(x) && i < len(y); i++ {
			if x[i] == nil || y[i] == nil {
				if x[i] == nil && y[i] == nil {
					continue
				}
				return 0, false
			}
			c, ok := compareValues(x[i], y[i])
			if !ok {
				return 0, false
			}
			if c != 0 {
				return c, true
			}
		}
		return cmp.Compare(len(x), len(y)), true
	}
	return 0, false
}

func compareNumbers(a, b any, k kind) int {
	switch k {
	case tDouble:
		return cmp.Compare(toFloat(a), toFloat(b))
	case tInt128:
		return toBig(a).Cmp(toBig(b))
	}
	return cmp.Compare(toInt64(a), toInt64(b))
}

func toInt64(v any) int64 {
	switch n := v.(type) {
	case int32:
		return int64(n)
	case int64:
		return n
	}
	return 0
}

// sortCompare is ORDER BY's total order: Ladybug sorts NULL as the largest
// value, so it comes last ascending and first descending (measured).
func sortCompare(a, b any) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	}
	c, ok := compareValues(a, b)
	if !ok {
		return cmp.Compare(kindOf(a), kindOf(b))
	}
	return c
}

// valueKey is a canonical encoding of a value for grouping and DISTINCT.
func valueKey(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteByte('_')
	case bool:
		if x {
			b.WriteString("T")
		} else {
			b.WriteString("F")
		}
	case int32:
		b.WriteString("I" + strconv.FormatInt(int64(x), 10))
	case int64:
		b.WriteString("I" + strconv.FormatInt(x, 10))
	case *big.Int:
		b.WriteString("I" + x.String())
	case float64:
		b.WriteString("D" + strconv.FormatFloat(x, 'g', -1, 64))
	case string:
		b.WriteString("S" + strconv.Itoa(len(x)) + ":" + x)
	case nodeRef:
		b.WriteString("N" + strconv.Itoa(int(x.t)) + "." + strconv.FormatUint(uint64(x.row), 10))
	case relRef:
		b.WriteString("R" + strconv.Itoa(int(x.t)) + "." + strconv.FormatUint(uint64(x.edge), 10))
	case *pathVal:
		b.WriteString("P(")
		for _, n := range x.nodes {
			valueKey(b, n)
		}
		b.WriteByte('|')
		for _, r := range x.rels {
			valueKey(b, r)
		}
		b.WriteByte(')')
	case []any:
		b.WriteString("L(")
		for _, e := range x {
			valueKey(b, e)
			b.WriteByte(',')
		}
		b.WriteByte(')')
	case dateVal:
		b.WriteString("Dd" + strconv.FormatInt(int64(x), 10))
	case tsVal:
		b.WriteString("Dt" + strconv.FormatInt(int64(x), 10))
	case intervalVal:
		b.WriteString("Di" + strconv.FormatInt(int64(x.months), 10) + "." + strconv.FormatInt(int64(x.days), 10) + "." + strconv.FormatInt(x.micros, 10))
	case *structVal:
		b.WriteString("M(")
		for i, k := range x.keys {
			b.WriteString(k + "=")
			valueKey(b, x.vals[i])
			b.WriteByte(',')
		}
		b.WriteByte(')')
	default:
		b.WriteString("X")
	}
}

func rowKey(vals []any) string {
	var b strings.Builder
	for _, v := range vals {
		valueKey(&b, v)
		b.WriteByte(';')
	}
	return b.String()
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// arith applies + - * / % to two non-NULL numbers. The result kind is the
// wider operand's (INT32 + INT32 stays INT32, as in Ladybug); an integer
// overflow or division by zero is a runtime failure, as in Ladybug.
func arith(op byte, a, b any) any {
	k := numericJoin(kindOf(a), kindOf(b))
	switch k {
	case tDouble:
		x, y := toFloat(a), toFloat(b)
		switch op {
		case '+':
			return x + y
		case '-':
			return x - y
		case '*':
			return x * y
		case '/':
			return x / y
		}
		return math.Mod(x, y)
	case tInt128:
		x, y := toBig(a), toBig(b)
		z := new(big.Int)
		switch op {
		case '+':
			return z.Add(x, y)
		case '-':
			return z.Sub(x, y)
		case '*':
			return z.Mul(x, y)
		}
		if y.Sign() == 0 {
			fail(ClassRuntime, "Runtime exception: Divide by zero.")
		}
		if op == '/' {
			return z.Quo(x, y)
		}
		return z.Rem(x, y)
	}
	x, y := toInt64(a), toInt64(b)
	var r int64
	overflow := false
	switch op {
	case '+':
		r = x + y
		overflow = (x > 0 && y > 0 && r < 0) || (x < 0 && y < 0 && r >= 0)
	case '-':
		r = x - y
		overflow = (x >= 0 && y < 0 && r < 0) || (x < 0 && y > 0 && r >= 0)
	case '*':
		r = x * y
		overflow = x != 0 && (r/x != y || (x == -1 && y == math.MinInt64))
	case '/', '%':
		if y == 0 && op == '%' {
			fail(ClassRuntime, "Runtime exception: Modulo by zero.")
		}
		if y == 0 {
			fail(ClassRuntime, "Runtime exception: Divide by zero.")
		}
		if op == '/' {
			r = x / y
		} else {
			r = x % y
		}
	}
	if k == tInt32 {
		if overflow || r < math.MinInt32 || r > math.MaxInt32 {
			fail(ClassRuntime, "Overflow exception: Value %d is not within INT32 range", r)
		}
		return int32(r)
	}
	if overflow {
		fail(ClassRuntime, "Overflow exception: Value %d %c %d is not within INT64 range.", x, op, y)
	}
	return r
}
