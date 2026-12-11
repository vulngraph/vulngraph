package iac

import (
	"context"
	"errors"
	"path"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
)

// Evaluation bounds. The scanner reads repositories it does not control, and
// expression evaluation takes no context to cancel it, so every input is
// bounded before it is evaluated rather than after:
//   - for expressions are never evaluated (hasFor): nested ones expand
//     exponentially;
//   - only functions whose output is linear in their input are available, so
//     an expression's output is bounded by what it reads;
//   - an expression reading more than maxEvalInput bytes of variables and
//     locals is not evaluated, and a value over maxValueBytes is unknown, so a
//     chain of locals that each double the last stops at the cap;
//   - module calls nest at most maxModuleDepth deep.
//   - every evaluation is charged, input read and output built, against one
//     budget for the whole scan (maxScanWork): per-expression caps alone let a
//     large local referenced by thousands of attributes cost far more work
//     than the source is long. Every function call is charged the same way,
//     nested ones included (meteredFunctions), and refused once the budget is
//     spent or its result would exceed maxValueBytes, so a value cannot grow
//     inside one expression (nested jsonencode doubles at each level). Once
//     the budget is spent every further expression is unknown and the scan
//     reports itself truncated;
//   - an expression nests at most maxExprDepth nodes and maxCallDepth
//     function calls deep.
const (
	maxEvalInput   = 1 << 20
	maxValueBytes  = 256 << 10
	maxModuleDepth = 8
	maxScanWork    = 32 << 20
	maxExprDepth   = 64
	maxCallDepth   = 16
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

// errBudget refuses a function call the scan's budget cannot cover.
var errBudget = errors.New("iac: evaluation budget spent")

// meteredFunctions wraps every function so each call, however deeply nested,
// is charged its arguments before it runs and its result after, and refused
// when the budget is spent or the result exceeds maxValueBytes.
//
// The wrapper takes its arguments untyped and leaves the conversion to the
// wrapped function, after the charge: converting a tuple to a list or set
// unifies its element types pairwise, so a 15,000-element literal costs
// seconds before any function body runs, and cty's distinct then compares
// every element with every element kept. Both are charged at n²
// (quadraticArg). try and can keep their own parameters, which capture
// unevaluated expressions.
func meteredFunctions(m *meter) map[string]function.Function {
	out := make(map[string]function.Function, len(functions))
	for name, inner := range functions {
		spec := &function.Spec{Params: inner.Params(), VarParam: inner.VarParam(), Type: inner.ReturnTypeForValues}
		if name != "try" && name != "can" {
			spec.Params = make([]function.Parameter, len(spec.Params))
			for i, p := range inner.Params() {
				spec.Params[i] = untyped(p)
			}
			if vp := inner.VarParam(); vp != nil {
				u := untyped(*vp)
				spec.VarParam = &u
			}
			spec.Type = function.StaticReturnType(cty.DynamicPseudoType)
		}
		spec.Impl = func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			cost := 1
			for i, a := range args {
				cost += valueSize(a)
				if quadraticArg(name, paramType(inner, i), a) {
					n := a.LengthInt()
					cost += n * n
				}
			}
			if !m.charge(cost) {
				return cty.NilVal, errBudget
			}
			v, err := inner.Call(args)
			if err != nil {
				return cty.NilVal, err
			}
			// A call that builds more than maxValueBytes is the shape of
			// amplification (each nested jsonencode doubles its input), not
			// of configuration: it spends the scan's budget.
			size := valueSize(v)
			if size > maxValueBytes {
				m.spent = true
			}
			if !m.charge(size) {
				return cty.NilVal, errBudget
			}
			return v, nil
		}
		out[name] = function.New(spec)
	}
	return out
}

// quadraticArg reports whether passing a to a parameter of type pt costs the
// square of its length: every distinct argument, and a tuple or object the
// call must convert to a list, set or map.
func quadraticArg(fn string, pt cty.Type, a cty.Value) bool {
	if !a.IsKnown() || a.IsNull() || !a.CanIterateElements() {
		return false
	}
	if fn == "distinct" {
		return true
	}
	ty := a.Type()
	return (ty.IsTupleType() || ty.IsObjectType()) && (pt.IsListType() || pt.IsSetType() || pt.IsMapType())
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

// functions is the built-in function table: the pure Terraform functions whose
// result size is linear in their arguments. format, formatlist, join, replace,
// range, setproduct and pow can each build an output far larger than their
// input from a few bytes of source, and file, templatefile and the like read
// outside the configuration, so none of them is offered and a call to one is
// unknown.
var functions = map[string]function.Function{
	"abs":          stdlib.AbsoluteFunc,
	"can":          tryfunc.CanFunc,
	"coalesce":     stdlib.CoalesceFunc,
	"coalescelist": stdlib.CoalesceListFunc,
	"compact":      stdlib.CompactFunc,
	"concat":       stdlib.ConcatFunc,
	"contains":     stdlib.ContainsFunc,
	"distinct":     stdlib.DistinctFunc,
	"element":      stdlib.ElementFunc,
	"flatten":      stdlib.FlattenFunc,
	"index":        stdlib.IndexFunc,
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
	"try":          tryfunc.TryFunc,
	"upper":        stdlib.UpperFunc,
	"values":       stdlib.ValuesFunc,
	"zipmap":       stdlib.ZipmapFunc,
}

// unknownObject stands in for count, each, path and terraform: a reference
// to one evaluates to unknown rather than failing.
var unknownObject = cty.DynamicVal

// evaluator resolves the variables and locals of every module directory of
// one repository.
type evaluator struct {
	meter    *meter
	dirs     map[string][]moduleFile
	callers  map[string][]moduleCall
	scopes   map[string]*scope
	visiting map[string]bool
}

// moduleCall is a `module` block whose source is a directory of the same
// repository.
type moduleCall struct {
	dir  string
	body *hclsyntax.Body
}

// scope is what an expression in one module directory can read.
type scope struct {
	meter     *meter
	vars      map[string]cty.Value
	varsObj   cty.Value
	varSize   map[string]int
	locals    map[string]cty.Value
	localSize map[string]int
}

func newEvaluator(ctx context.Context, dirs map[string][]moduleFile) *evaluator {
	ev := &evaluator{meter: newMeter(ctx), dirs: dirs, callers: map[string][]moduleCall{}, scopes: map[string]*scope{}, visiting: map[string]bool{}}
	for dir, files := range dirs {
		for _, mf := range files {
			for _, blk := range mf.body.Blocks {
				if blk.Type != "module" {
					continue
				}
				src, ok := blk.Body.Attributes["source"]
				if !ok {
					continue
				}
				v, diags := src.Expr.Value(nil)
				if diags.HasErrors() || v.Type() != cty.String || !v.IsKnown() || v.IsNull() {
					continue
				}
				s := v.AsString()
				if !strings.HasPrefix(s, "./") && !strings.HasPrefix(s, "../") {
					continue // a registry, git or archive source is not in this repository
				}
				callee := path.Clean(path.Join(dir, s))
				if _, ok := dirs[callee]; ok {
					ev.callers[callee] = append(ev.callers[callee], moduleCall{dir: dir, body: blk.Body})
				}
			}
		}
	}
	return ev
}

// emptyScope reads nothing: variable defaults and variable files are
// evaluated in it, since Terraform requires them to be literal.
func (ev *evaluator) emptyScope() *scope {
	return &scope{meter: ev.meter, vars: map[string]cty.Value{}, varsObj: cty.EmptyObjectVal, varSize: map[string]int{}, locals: map[string]cty.Value{}, localSize: map[string]int{}}
}

// scope returns dir's scope, building it on first use. A directory reached
// again while its own scope is being built (a module cycle), or past
// maxModuleDepth, gets every variable unknown.
func (ev *evaluator) scope(dir string, depth int) *scope {
	if sc, ok := ev.scopes[dir]; ok {
		return sc
	}
	if ev.visiting[dir] || depth > maxModuleDepth {
		return ev.unknownScope(dir)
	}
	ev.visiting[dir] = true
	defer delete(ev.visiting, dir)

	sc := ev.emptyScope()
	for name, v := range ev.variables(dir, depth) {
		sc.vars[name] = v
		sc.varSize[name] = valueSize(v)
	}
	sc.varsObj = cty.ObjectVal(sc.vars)
	sc.resolveLocals(ev.dirs[dir])
	ev.scopes[dir] = sc
	return sc
}

func (ev *evaluator) unknownScope(dir string) *scope {
	sc := ev.emptyScope()
	for name := range declaredVariables(ev.dirs[dir]) {
		sc.vars[name] = cty.DynamicVal
	}
	sc.varsObj = cty.ObjectVal(sc.vars)
	sc.resolveLocals(ev.dirs[dir])
	return sc
}

// declaredVariables returns each `variable` block's default expression, nil
// for one with no default.
func declaredVariables(files []moduleFile) map[string]hclsyntax.Expression {
	out := map[string]hclsyntax.Expression{}
	for _, mf := range files {
		if !strings.HasSuffix(mf.name, ".tf") {
			continue
		}
		for _, blk := range mf.body.Blocks {
			if blk.Type != "variable" || len(blk.Labels) != 1 {
				continue
			}
			if _, dup := out[blk.Labels[0]]; dup {
				continue
			}
			var def hclsyntax.Expression
			if attr, ok := blk.Body.Attributes["default"]; ok {
				def = attr.Expr
			}
			out[blk.Labels[0]] = def
		}
	}
	return out
}

// variables returns the value of each variable dir declares. In a root
// module that is the auto-loaded variable files' value, else the default. In
// a module the repository calls, it is the value every caller passes, else
// the default when no caller passes one; callers that disagree, or a value
// one cannot be known, leave it unknown. A variable with no value is unknown.
func (ev *evaluator) variables(dir string, depth int) map[string]cty.Value {
	empty := ev.emptyScope()
	declared := declaredVariables(ev.dirs[dir])
	out := make(map[string]cty.Value, len(declared))
	defaults := make(map[string]cty.Value, len(declared))
	for name, def := range declared {
		defaults[name] = cty.DynamicVal
		if def != nil {
			if v, ok := empty.evalCty(def); ok {
				defaults[name] = v
			}
		}
	}

	calls := ev.callers[dir]
	if len(calls) == 0 {
		maps := autoVarValues(ev.dirs[dir], empty)
		for name := range declared {
			out[name] = defaults[name]
			if v, ok := maps[name]; ok {
				out[name] = v
			}
		}
		return out
	}
	for name := range declared {
		var agreed cty.Value
		for i, call := range calls {
			v := defaults[name]
			if attr, ok := call.body.Attributes[name]; ok {
				v = cty.DynamicVal
				if cv, ok := ev.scope(call.dir, depth+1).evalCty(attr.Expr); ok {
					v = cv
				}
			}
			if i == 0 {
				agreed = v
				continue
			}
			if !v.IsWhollyKnown() || !agreed.IsWhollyKnown() || !v.RawEquals(agreed) {
				agreed = cty.DynamicVal
			}
		}
		out[name] = agreed
	}
	return out
}

// autoVarValues reads the variable files Terraform loads on its own, in its
// order: terraform.tfvars, then *.auto.tfvars by name, a later file
// overriding an earlier one.
func autoVarValues(files []moduleFile, empty *scope) map[string]cty.Value {
	var ordered []moduleFile
	for _, mf := range files {
		if isAutoVarFile(mf.name) {
			ordered = append(ordered, mf)
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		ri, rj := path.Base(ordered[i].name) == "terraform.tfvars", path.Base(ordered[j].name) == "terraform.tfvars"
		if ri != rj {
			return ri
		}
		return ordered[i].name < ordered[j].name
	})
	out := map[string]cty.Value{}
	for _, mf := range ordered {
		for name, attr := range mf.body.Attributes {
			if v, ok := empty.evalCty(attr.Expr); ok {
				out[name] = v
			} else {
				out[name] = cty.DynamicVal
			}
		}
	}
	return out
}

// resolveLocals evaluates the module's locals in dependency order (Kahn's
// algorithm over local.* references), so each is evaluated once. A local in a
// cycle, or one depending on a local that is not known, is unknown.
func (s *scope) resolveLocals(files []moduleFile) {
	exprs := map[string]hclsyntax.Expression{}
	for _, mf := range files {
		if !strings.HasSuffix(mf.name, ".tf") {
			continue
		}
		for _, blk := range mf.body.Blocks {
			if blk.Type != "locals" {
				continue
			}
			for name, attr := range blk.Body.Attributes {
				if _, dup := exprs[name]; !dup {
					exprs[name] = attr.Expr
				}
			}
		}
	}
	indegree := make(map[string]int, len(exprs))
	dependents := map[string][]string{}
	for name, expr := range exprs {
		seen := map[string]bool{}
		for _, dep := range localRefs(expr) {
			if _, ok := exprs[dep]; ok && !seen[dep] {
				seen[dep] = true
				indegree[name]++
				dependents[dep] = append(dependents[dep], name)
			}
		}
	}
	var ready []string
	for name := range exprs {
		if indegree[name] == 0 {
			ready = append(ready, name)
		}
	}
	sort.Strings(ready)
	for len(ready) > 0 {
		name := ready[0]
		ready = ready[1:]
		v, ok := s.evalCty(exprs[name])
		if !ok {
			v = cty.DynamicVal
		}
		s.locals[name] = v
		s.localSize[name] = valueSize(v)
		for _, d := range dependents[name] {
			indegree[d]--
			if indegree[d] == 0 {
				ready = append(ready, d)
			}
		}
	}
	for name := range exprs {
		if _, ok := s.locals[name]; !ok {
			s.locals[name] = cty.DynamicVal
			s.localSize[name] = 1
		}
	}
}

// localRefs returns the local names expr reads.
func localRefs(expr hclsyntax.Expression) []string {
	var out []string
	for _, t := range expr.Variables() {
		if names := traversalNames(t); len(names) >= 2 && names[0] == "local" {
			out = append(out, names[1])
		}
	}
	return out
}

// eval returns expr's statically known value. ok is false when the value is
// not known before apply; a known null is ok with an empty Kind.
func (s *scope) eval(expr hclsyntax.Expression) (Value, bool) {
	v, ok := s.evalCty(expr)
	if !ok {
		return Value{}, false
	}
	if v.IsNull() {
		return Value{}, true
	}
	return toValue(v)
}

// evalCty evaluates expr within the bounds above. ok is false for anything
// not wholly known: a reference to a resource, data source, module output or
// undeclared name fails evaluation, and an unknown variable or local makes
// the result unknown.
func (s *scope) evalCty(expr hclsyntax.Expression) (cty.Value, bool) {
	if hasFor(expr) || tooDeep(expr) {
		return cty.NilVal, false
	}
	cost := 0
	locals := map[string]cty.Value{}
	for _, t := range expr.Variables() {
		names := traversalNames(t)
		if len(names) < 2 {
			continue
		}
		switch names[0] {
		case "var":
			cost += s.varSize[names[1]]
		case "local":
			if v, ok := s.locals[names[1]]; ok {
				locals[names[1]] = v
				cost += s.localSize[names[1]]
			}
		}
	}
	if cost > maxEvalInput || !s.meter.charge(cost+1) {
		return cty.NilVal, false
	}
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"var":       s.varsObj,
			"local":     cty.ObjectVal(locals),
			"count":     unknownObject,
			"each":      unknownObject,
			"path":      unknownObject,
			"terraform": unknownObject,
		},
		Functions: s.meter.funcs,
	}
	v, diags := expr.Value(ctx)
	if diags.HasErrors() || v == cty.NilVal {
		return cty.NilVal, false
	}
	size := valueSize(v)
	if !s.meter.charge(size) || !v.IsWhollyKnown() || size > maxValueBytes {
		return cty.NilVal, false
	}
	return v, true
}

// depthWalker measures an expression's node depth and function-call depth.
type depthWalker struct {
	depth, calls, maxDepth, maxCalls int
}

func (w *depthWalker) Enter(n hclsyntax.Node) hcl.Diagnostics {
	w.depth++
	w.maxDepth = max(w.maxDepth, w.depth)
	if _, ok := n.(*hclsyntax.FunctionCallExpr); ok {
		w.calls++
		w.maxCalls = max(w.maxCalls, w.calls)
	}
	return nil
}

func (w *depthWalker) Exit(n hclsyntax.Node) hcl.Diagnostics {
	w.depth--
	if _, ok := n.(*hclsyntax.FunctionCallExpr); ok {
		w.calls--
	}
	return nil
}

// tooDeep reports whether expr nests deeper than maxExprDepth nodes or
// maxCallDepth function calls.
func tooDeep(expr hclsyntax.Expression) bool {
	w := &depthWalker{}
	_ = hclsyntax.Walk(expr, w)
	return w.maxDepth > maxExprDepth || w.maxCalls > maxCallDepth
}

// valueSize is an estimate of v's size in bytes, counted only up to just past
// maxValueBytes.
func valueSize(v cty.Value) int {
	n := 0
	var walk func(cty.Value)
	walk = func(v cty.Value) {
		if n > maxValueBytes {
			return
		}
		switch {
		case !v.IsKnown() || v.IsNull():
			n++
		case v.Type() == cty.String:
			n += len(v.AsString())
		case v.Type() == cty.Number || v.Type() == cty.Bool:
			n += 8
		case v.CanIterateElements():
			for it := v.ElementIterator(); it.Next() && n <= maxValueBytes; {
				k, e := it.Element()
				if k.Type() == cty.String {
					n += len(k.AsString())
				}
				n += 8
				walk(e)
			}
		default:
			n += 8
		}
	}
	walk(v)
	return n
}

// toValue converts a wholly known value. Objects and maps both become maps.
func toValue(v cty.Value) (Value, bool) {
	if v.IsNull() {
		return Value{}, true
	}
	ty := v.Type()
	switch {
	case ty == cty.String:
		return Value{Kind: "string", Str: v.AsString()}, true
	case ty == cty.Bool:
		return Value{Kind: "bool", Bool: v.True()}, true
	case ty == cty.Number:
		i, _ := v.AsBigFloat().Int64()
		return Value{Kind: "number", Num: i}, true
	case ty.IsTupleType() || ty.IsListType() || ty.IsSetType():
		out := Value{Kind: "list"}
		for it := v.ElementIterator(); it.Next(); {
			_, ev := it.Element()
			item, ok := toValue(ev)
			if !ok {
				return Value{}, false
			}
			out.Items = append(out.Items, item)
			if item.Kind == "string" {
				out.List = append(out.List, item.Str)
			}
		}
		return out, true
	case ty.IsMapType() || ty.IsObjectType():
		out := Value{Kind: "map", Map: map[string]Value{}}
		for it := v.ElementIterator(); it.Next(); {
			k, ev := it.Element()
			item, ok := toValue(ev)
			if !ok {
				return Value{}, false
			}
			out.Map[k.AsString()] = item
		}
		return out, true
	}
	return Value{}, false
}
