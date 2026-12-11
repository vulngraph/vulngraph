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
	case int8, int16, uint8, uint16, uint32:
		return float64(toInt64(n))
	case uint64:
		return float64(n)
	case float32:
		return float64(n)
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
	case int8, int16, uint8, uint16, uint32:
		return big.NewInt(toInt64(n))
	case uint64:
		return new(big.Int).SetUint64(n)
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
// combined with: the graph engine's implicit STRING cast, which fails at run time on
// a value that does not parse.
func castString(s string, to kind) any {
	t := strings.TrimSpace(s)
	switch to {
	case tDouble, tFloat:
		f, err := strconv.ParseFloat(t, 64)
		if err != nil {
			fail(ClassRuntime, "Conversion exception: Cast failed. Could not convert \"%s\" to %s.", s, to)
		}
		return widen(f, to)
	case tBool:
		switch strings.ToLower(t) {
		case "true":
			return true
		case "false":
			return false
		}
		fail(ClassRuntime, "Conversion exception: Cast failed. Could not convert \"%s\" to BOOL.", s)
	case tUInt64:
		n, err := strconv.ParseUint(t, 10, 64)
		if err != nil {
			fail(ClassRuntime, "Conversion exception: Cast failed. Could not convert \"%s\" to UINT64.", s)
		}
		return n
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil {
		fail(ClassRuntime, "Conversion exception: Cast failed. Could not convert \"%s\" to INT64.", s)
	}
	if !fits(n, to) {
		fail(ClassRuntime, "Conversion exception: Cast failed. Could not convert \"%s\" to %s.", s, to)
	}
	return narrow(n, to)
}

// coerce applies the implicit cast between a string and a numeric or bool
// operand, so the pair can be compared.
func (r *runner) coerce(a, b any) (any, any) {
	ka, kb := kindOf(a), kindOf(b)
	if ka == tString && kb.temporal() {
		return r.castValue(a, kb), b
	}
	if kb == tString && ka.temporal() {
		return a, r.castValue(b, ka)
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
func (r *runner) compareValues(a, b any) (c int, ok bool) { return r.compareAt(a, b, 1) }

// compareAt is compareValues of values depth levels into the ones compared;
// it ticks once a list item.
func (r *runner) compareAt(a, b any, depth int) (c int, ok bool) {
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
	case *listVal:
		checkDepth(depth)
		xs, ys := x.items, b.(*listVal).items
		for i := 0; i < len(xs) && i < len(ys); i++ {
			r.tick()
			if xs[i] == nil || ys[i] == nil {
				if xs[i] == nil && ys[i] == nil {
					continue
				}
				return 0, false
			}
			c, ok := r.compareAt(xs[i], ys[i], depth+1)
			if !ok {
				return 0, false
			}
			if c != 0 {
				return c, true
			}
		}
		return cmp.Compare(len(xs), len(ys)), true
	}
	return 0, false
}

func compareNumbers(a, b any, k kind) int {
	switch k {
	case tDouble, tFloat:
		return cmp.Compare(toFloat(a), toFloat(b))
	case tInt128, tUInt64:
		return toBig(a).Cmp(toBig(b))
	}
	return cmp.Compare(toInt64(a), toInt64(b))
}

func toInt64(v any) int64 {
	switch n := v.(type) {
	case int8:
		return int64(n)
	case int16:
		return int64(n)
	case int32:
		return int64(n)
	case int64:
		return n
	case uint8:
		return int64(n)
	case uint16:
		return int64(n)
	case uint32:
		return int64(n)
	case uint64:
		return int64(n)
	case float64:
		return floatToInt64(n)
	case float32:
		return floatToInt64(float64(n))
	}
	return 0
}

// floatToInt64 is a DOUBLE or FLOAT cast to INT64: rounded half to even
// (measured: to_int64(2.5) is 2), and an overflow when out of range rather
// than Go's implementation-defined conversion.
func floatToInt64(f float64) int64 {
	r := math.RoundToEven(f)
	if math.IsNaN(r) || r < math.MinInt64 || r >= math.MaxInt64 {
		fail(ClassRuntime, "Overflow exception: Value %v is not within INT64 range", f)
	}
	return int64(r)
}

// sortCompare is ORDER BY's total order: The graph engine sorts NULL as the largest
// value, so it comes last ascending and first descending (measured).
func (r *runner) sortCompare(a, b any) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	}
	c, ok := r.compareValues(a, b)
	if !ok {
		return cmp.Compare(kindOf(a), kindOf(b))
	}
	return c
}

// valueKey is a canonical encoding of a value for grouping and DISTINCT.
func (r *runner) valueKey(b *strings.Builder, v any) { r.keyAt(b, v, 1) }

// keyAt is valueKey of a value depth levels into the one encoded; it ticks
// once a list or struct item.
func (r *runner) keyAt(b *strings.Builder, v any, depth int) {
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
	case int8, int16, uint8, uint16, uint32:
		b.WriteString("I" + strconv.FormatInt(toInt64(x), 10))
	case uint64:
		b.WriteString("I" + strconv.FormatUint(x, 10))
	case float32:
		b.WriteString("D" + strconv.FormatFloat(float64(x), 'g', -1, 32))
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
		r.work(len(x.nodes) + len(x.rels))
		for _, n := range x.nodes {
			r.keyAt(b, n, depth+1)
		}
		b.WriteByte('|')
		for _, e := range x.rels {
			r.keyAt(b, e, depth+1)
		}
		b.WriteByte(')')
	case *listVal:
		checkDepth(depth)
		b.WriteString("L(")
		for _, e := range x.items {
			r.tick()
			r.keyAt(b, e, depth+1)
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
		checkDepth(depth)
		b.WriteString("M(")
		for i, k := range x.keys {
			r.tick()
			b.WriteString(k + "=")
			r.keyAt(b, x.vals[i], depth+1)
			b.WriteByte(',')
		}
		b.WriteByte(')')
	default:
		b.WriteString("X")
	}
}

func (r *runner) rowKey(vals []any) string {
	var b strings.Builder
	for _, v := range vals {
		r.valueKey(&b, v)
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

// arith applies + - * / % to two non-NULL numbers, computed in k (the
// bound result type; the wider operand's when unknown). INT32 + INT32 stays
// INT32, as in the graph engine; an integer overflow or division by zero is a
// runtime failure, as in the graph engine.
func arith(op byte, a, b any, k kind) any {
	if !k.numeric() {
		k = numericJoin(kindOf(a), kindOf(b))
	}
	switch k {
	case tDouble, tFloat:
		x, y := toFloat(a), toFloat(b)
		var r float64
		switch op {
		case '+':
			r = x + y
		case '-':
			r = x - y
		case '*':
			r = x * y
		case '/':
			r = x / y
		default:
			r = math.Mod(x, y)
		}
		if k == tFloat {
			return float32(r)
		}
		return r
	case tInt128, tUInt64:
		x, y := toBig(a), toBig(b)
		z := new(big.Int)
		switch op {
		case '+':
			z.Add(x, y)
		case '-':
			z.Sub(x, y)
		case '*':
			z.Mul(x, y)
		default:
			if y.Sign() == 0 {
				fail(ClassRuntime, "Runtime exception: Divide by zero.")
			}
			if op == '/' {
				z.Quo(x, y)
			} else {
				z.Rem(x, y)
			}
		}
		if k == tUInt64 {
			if !z.IsUint64() {
				fail(ClassRuntime, "Overflow exception: Value %s is not within UINT64 range", z)
			}
			return z.Uint64()
		}
		return z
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
			overflow = x == math.MinInt64 && y == -1
		} else {
			r = x % y
		}
	}
	if overflow && k == tInt64 {
		fail(ClassRuntime, "Overflow exception: Value %d %c %d is not within INT64 range.", x, op, y)
	}
	if overflow || !fits(r, k) {
		fail(ClassRuntime, "Overflow exception: Value %d is not within %s range", r, k)
	}
	return narrow(r, k)
}

// intRange is each fixed-width integer type's bounds.
var intRange = map[kind][2]int64{
	tInt8: {math.MinInt8, math.MaxInt8}, tInt16: {math.MinInt16, math.MaxInt16}, tInt32: {math.MinInt32, math.MaxInt32},
	tUInt8: {0, math.MaxUint8}, tUInt16: {0, math.MaxUint16}, tUInt32: {0, math.MaxUint32},
}

func fits(n int64, k kind) bool {
	b, ok := intRange[k]
	return !ok || (n >= b[0] && n <= b[1])
}

// narrow is an INT64 as k's Go type; a value outside k's range is an
// overflow, never a wrapped value. The bounds are written out per case so a
// reader (and CodeQL) sees each conversion guarded.
func narrow(n int64, k kind) any {
	switch k {
	case tInt8:
		if n >= math.MinInt8 && n <= math.MaxInt8 {
			return int8(n)
		}
	case tInt16:
		if n >= math.MinInt16 && n <= math.MaxInt16 {
			return int16(n)
		}
	case tInt32:
		if n >= math.MinInt32 && n <= math.MaxInt32 {
			return int32(n)
		}
	case tUInt8:
		if n >= 0 && n <= math.MaxUint8 {
			return uint8(n)
		}
	case tUInt16:
		if n >= 0 && n <= math.MaxUint16 {
			return uint16(n)
		}
	case tUInt32:
		if n >= 0 && n <= math.MaxUint32 {
			return uint32(n)
		}
	case tUInt64:
		if n >= 0 {
			return uint64(n)
		}
	case tFloat:
		return float32(n)
	default:
		return n
	}
	fail(ClassRuntime, "Overflow exception: Value %d is not within %s range", n, k)
	return nil
}
