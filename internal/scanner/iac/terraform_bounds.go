package iac

import (
	"context"
	"errors"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/customdecode"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
)

// Evaluation bounds. The scanner reads repositories it does not control, and
// expression evaluation takes no context to cancel it, so inputs are bounded
// by their shape before anything is evaluated, and the evaluation that does
// run is charged:
//   - for expressions are never evaluated (hasFor): nested ones expand
//     exponentially;
//   - an expression nests at most maxExprDepth nodes and maxCallDepth function
//     calls deep, and at most maxTryDepth try or can calls, and no tuple or
//     object literal in it holds more than maxElements items (outOfBounds);
//   - no value — a local, a variable, a function result —
//     holds more than maxElements elements in all or maxValueBytes bytes
//     (elementCount, valueSize). A value over either is unknown, and so is every
//     expression reading it. Real configuration sits far below both; the
//     conversions and comparisons cty runs on collections (unifying a tuple's
//     element types, distinct, a conditional over two collections) are
//     quadratic, and bounding n bounds them;
//   - an expression reading more than maxEvalInput bytes of variables and
//     locals is not evaluated;
//   - module calls nest at most maxModuleDepth deep;
//   - every evaluation, and every function call within it, is charged its input
//     and output against one budget for the whole scan (maxScanWork). Once it is
//     spent every further expression is unknown and the scan reports itself
//     truncated.
const (
	maxEvalInput   = 1 << 20
	maxValueBytes  = 256 << 10
	maxElements    = 1000
	maxModuleDepth = 8
	maxScanWork    = 32 << 20
	maxExprDepth   = 64
	maxCallDepth   = 16
	maxTryDepth    = 2
)

// meter is a scan's evaluation budget and its cancellation, and the function
// table charged against it.
type meter struct {
	ctx   context.Context
	left  int64
	spent bool
	funcs map[string]function.Function
}

func newMeter(ctx context.Context) *meter {
	m := &meter{ctx: ctx, left: maxScanWork}
	m.funcs = meteredFunctions(m)
	return m
}

// errBudget refuses a function call the scan's budget or the value bounds
// cannot cover.
var errBudget = errors.New("iac: evaluation bound exceeded")

// stopped reports whether evaluation must stop: the budget is spent or the
// scan was cancelled.
func (m *meter) stopped() bool {
	if m.spent {
		return true
	}
	if m.ctx.Err() != nil {
		m.spent = true
	}
	return m.spent
}

// charge takes n units of work; false once the budget cannot cover them.
func (m *meter) charge(n int) bool {
	if m.stopped() {
		return false
	}
	m.left -= int64(n)
	if m.left < 0 {
		m.spent = true
		return false
	}
	return true
}

// refuse refuses a call. Its error makes the expression unknown: try and can
// never turn a failure into a decided value (tryFunc), so no fallback can
// stand in for it.
func (m *meter) refuse() (cty.Value, error) {
	return cty.NilVal, errBudget
}

// functions is the built-in function table: the pure Terraform functions whose
// result size is linear in their arguments. format, formatlist, join, replace,
// range, setproduct and pow can each build an output far larger than their
// input from a few bytes of source, and file, templatefile and the like read
// outside the configuration, so none of them is offered and a call to one is
// unknown. try and can are this package's own (tryFunc, canFunc). cty's
// IndexFunc is the collection[key] operator, not Terraform's index(list,
// value), so index is not offered either.
var functions = map[string]function.Function{
	"abs":          stdlib.AbsoluteFunc,
	"coalesce":     stdlib.CoalesceFunc,
	"coalescelist": stdlib.CoalesceListFunc,
	"compact":      stdlib.CompactFunc,
	"concat":       stdlib.ConcatFunc,
	"contains":     stdlib.ContainsFunc,
	"distinct":     stdlib.DistinctFunc,
	"element":      stdlib.ElementFunc,
	"flatten":      stdlib.FlattenFunc,
	"jsondecode":   stdlib.JSONDecodeFunc,
	"jsonencode":   stdlib.JSONEncodeFunc,
	"keys":         stdlib.KeysFunc,
	"length":       stdlib.LengthFunc,
	"lookup":       stdlib.LookupFunc,
	"lower":        stdlib.LowerFunc,
	"max":          stdlib.MaxFunc,
	"merge":        stdlib.MergeFunc,
	"min":          stdlib.MinFunc,
	"reverse":      stdlib.ReverseListFunc,
	"slice":        stdlib.SliceFunc,
	"sort":         stdlib.SortFunc,
	"split":        stdlib.SplitFunc,
	"substr":       stdlib.SubstrFunc,
	"tobool":       stdlib.MakeToFunc(cty.Bool),
	"tolist":       stdlib.MakeToFunc(cty.List(cty.DynamicPseudoType)),
	"tomap":        stdlib.MakeToFunc(cty.Map(cty.DynamicPseudoType)),
	"tonumber":     stdlib.MakeToFunc(cty.Number),
	"toset":        stdlib.MakeToFunc(cty.Set(cty.DynamicPseudoType)),
	"tostring":     stdlib.MakeToFunc(cty.String),
	"trim":         stdlib.TrimFunc,
	"trimprefix":   stdlib.TrimPrefixFunc,
	"trimspace":    stdlib.TrimSpaceFunc,
	"trimsuffix":   stdlib.TrimSuffixFunc,
	"upper":        stdlib.UpperFunc,
	"values":       stdlib.ValuesFunc,
	"zipmap":       stdlib.ZipmapFunc,
}

// meteredFunctions wraps every function so each call, however deeply nested,
// is charged its arguments before it runs and its result after, and refused
// when the budget is spent or the result exceeds maxValueBytes or
// maxElements.
//
// The wrapper takes its arguments untyped, so HCL does not convert them before
// the charge, and converts each to the wrapped function's parameter type
// itself, as HCL would, before calling it. distinct is charged the square of
// its list's length.
func meteredFunctions(m *meter) map[string]function.Function {
	out := make(map[string]function.Function, len(functions)+2)
	for name, inner := range functions {
		spec := &function.Spec{Type: function.StaticReturnType(cty.DynamicPseudoType)}
		for _, p := range inner.Params() {
			spec.Params = append(spec.Params, untyped(p))
		}
		if vp := inner.VarParam(); vp != nil {
			u := untyped(*vp)
			spec.VarParam = &u
		}
		spec.Impl = func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			cost := 1
			for _, a := range args {
				cost += valueSize(a)
				if name == "distinct" && a.IsKnown() && !a.IsNull() && a.CanIterateElements() {
					n := a.LengthInt()
					cost += n * n
				}
			}
			if !m.charge(cost) {
				return m.refuse()
			}
			for _, a := range args {
				if valueSize(a) > maxValueBytes {
					return m.refuse() // converting it (a huge number to a string) is the cost
				}
			}
			converted := make([]cty.Value, len(args))
			for i, a := range args {
				c, err := convert.Convert(a, paramType(inner, i))
				if err != nil {
					return cty.NilVal, function.NewArgError(i, err)
				}
				converted[i] = c
			}
			v, err := inner.Call(converted)
			if err != nil {
				return cty.NilVal, err
			}
			// A call that builds more than the value bounds is amplification
			// (each nested jsonencode doubles its input), not configuration:
			// its value is unknown.
			size := valueSize(v)
			charged := m.charge(size)
			if !charged || size > maxValueBytes || elementCount(v) > maxElements {
				return m.refuse()
			}
			return v, nil
		}
		out[name] = function.New(spec)
	}
	out["try"] = tryFunc(m)
	out["can"] = canFunc(m)
	return out
}

// paramType is the declared type of fn's i-th argument.
func paramType(fn function.Function, i int) cty.Type {
	if ps := fn.Params(); i < len(ps) {
		return ps[i].Type
	}
	if vp := fn.VarParam(); vp != nil {
		return vp.Type
	}
	return cty.DynamicPseudoType
}

// untyped is p accepting any value, so conversion to p's type happens inside
// the wrapped call, after it is charged.
func untyped(p function.Parameter) function.Parameter {
	p.Type = cty.DynamicPseudoType
	p.AllowDynamicType = true
	return p
}

// tryFunc is try for a static scanner: the first expression's value when it
// succeeds, and unknown otherwise. Terraform would fall back to a later
// expression, but here an expression also fails for reasons Terraform does not
// have — a function this package does not offer, a bound — so a fallback is
// never taken as the decided value. Its return type is static, so HCL
// evaluates the expression once rather than again for the type.
func tryFunc(m *meter) function.Function {
	return function.New(&function.Spec{
		VarParam: &function.Parameter{Name: "expressions", Type: customdecode.ExpressionClosureType},
		Type:     function.StaticReturnType(cty.DynamicPseudoType),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			if len(args) == 0 {
				return cty.NilVal, errors.New("at least one argument is required")
			}
			if !m.charge(1) {
				return m.refuse()
			}
			v, diags := customdecode.ExpressionClosureFromVal(args[0]).Value()
			if diags.HasErrors() || !v.IsWhollyKnown() {
				return cty.DynamicVal, nil
			}
			return v, nil
		},
	})
}

// canFunc is can on the same terms: true when the expression succeeds, and
// unknown rather than false when it does not.
func canFunc(m *meter) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "expression", Type: customdecode.ExpressionClosureType}},
		Type:   function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			if !m.charge(1) {
				return m.refuse()
			}
			v, diags := customdecode.ExpressionClosureFromVal(args[0]).Value()
			if diags.HasErrors() || !v.IsWhollyKnown() {
				return cty.UnknownVal(cty.Bool), nil
			}
			return cty.True, nil
		},
	})
}

// depthWalker measures an expression's node depth, function-call depth and
// try/can depth.
type depthWalker struct {
	depth, calls, tries          int
	maxDepth, maxCalls, maxTries int
	tooWide                      bool
}

func (w *depthWalker) Enter(n hclsyntax.Node) hcl.Diagnostics {
	w.depth++
	w.maxDepth = max(w.maxDepth, w.depth)
	switch e := n.(type) {
	case *hclsyntax.FunctionCallExpr:
		w.calls++
		w.maxCalls = max(w.maxCalls, w.calls)
		if e.Name == "try" || e.Name == "can" {
			w.tries++
			w.maxTries = max(w.maxTries, w.tries)
		}
	case *hclsyntax.TupleConsExpr:
		w.tooWide = w.tooWide || len(e.Exprs) > maxElements
	case *hclsyntax.ObjectConsExpr:
		w.tooWide = w.tooWide || len(e.Items) > maxElements
	case *hclsyntax.LiteralValueExpr:
		w.tooWide = w.tooWide || (e.Val.Type() == cty.Number && numberOutOfRange(e.Val))
	}
	return nil
}

func (w *depthWalker) Exit(n hclsyntax.Node) hcl.Diagnostics {
	w.depth--
	if e, ok := n.(*hclsyntax.FunctionCallExpr); ok {
		w.calls--
		if e.Name == "try" || e.Name == "can" {
			w.tries--
		}
	}
	return nil
}

// outOfBounds reports, before expr is evaluated, whether it nests deeper than
// maxExprDepth nodes, maxCallDepth function calls or maxTryDepth try/can
// calls, or writes a tuple or object with more than maxElements items.
func outOfBounds(expr hclsyntax.Expression) bool {
	w := &depthWalker{}
	_ = hclsyntax.Walk(expr, w)
	return w.tooWide || w.maxDepth > maxExprDepth || w.maxCalls > maxCallDepth || w.maxTries > maxTryDepth
}

// maxNumberExp bounds a number's binary exponent, about 10^10000 either way:
// formatting or converting a number like 1e5000000 takes seconds and
// megabytes while it counts as eight bytes.
const maxNumberExp = 33220

// numberOutOfRange reports whether v is a known number outside the exponent
// bound. Such a number is unknown, like any other value past a bound.
func numberOutOfRange(v cty.Value) bool {
	if !v.IsKnown() || v.IsNull() || v.Type() != cty.Number {
		return false
	}
	bf := v.AsBigFloat()
	if bf.IsInf() {
		return true
	}
	exp := bf.MantExp(nil)
	return exp > maxNumberExp || exp < -maxNumberExp
}

// elementCount counts v's collection elements at every level, stopping just
// past maxElements.
func elementCount(v cty.Value) int {
	n := 0
	var walk func(cty.Value)
	walk = func(v cty.Value) {
		if n > maxElements || !v.IsKnown() || v.IsNull() || !v.CanIterateElements() || v.Type().IsCapsuleType() {
			return
		}
		for it := v.ElementIterator(); it.Next() && n <= maxElements; {
			n++
			_, e := it.Element()
			walk(e)
		}
	}
	walk(v)
	return n
}
