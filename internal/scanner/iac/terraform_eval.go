package iac

import (
	"context"
	"math/big"
	"path"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// unknownObject stands in for count, each, path and terraform: a reference
// to one evaluates to unknown rather than failing.
var unknownObject = cty.DynamicVal

// evaluator resolves the variables and locals of every module directory of
// one repository.
type evaluator struct {
	meter *meter
	// variablesUnknown makes every variable unknown (ScanOptions).
	variablesUnknown bool
	dirs             map[string][]moduleFile
	callers          map[string][]moduleCall
	scopes           map[string]*scope
	visiting         map[string]bool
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
	return &scope{meter: ev.meter, vars: map[string]cty.Value{}, varSize: map[string]int{}, locals: map[string]cty.Value{}, localSize: map[string]int{}}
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
	sc.resolveLocals(ev.dirs[dir])
	ev.scopes[dir] = sc
	return sc
}

func (ev *evaluator) unknownScope(dir string) *scope {
	sc := ev.emptyScope()
	for name := range declaredVariables(ev.dirs[dir], sc) {
		sc.vars[name] = cty.DynamicVal
	}
	sc.resolveLocals(ev.dirs[dir])
	return sc
}

// declaredVariables returns each `variable` block of the module.
func declaredVariables(files []moduleFile, empty *scope) map[string]varDecl {
	out := map[string]varDecl{}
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
			out[blk.Labels[0]] = readVarDecl(blk.Body, empty)
		}
	}
	return out
}

// variables returns the value of each variable dir declares, converted to its
// declared type (varDecl.constrain). In a root module that is the
// auto-loaded variable files' value, else the default. In a module the
// repository calls, it is the value every caller passes, else the default
// when no caller passes one; callers that disagree, or a value one cannot be
// known, leave it unknown. A variable with no value is unknown.
func (ev *evaluator) variables(dir string, depth int) map[string]cty.Value {
	empty := ev.emptyScope()
	declared := declaredVariables(ev.dirs[dir], empty)
	out := make(map[string]cty.Value, len(declared))
	if ev.variablesUnknown {
		for name := range declared {
			out[name] = cty.DynamicVal
		}
		return out
	}
	defaults := make(map[string]cty.Value, len(declared))
	for name, d := range declared {
		defaults[name] = cty.DynamicVal
		if d.def != nil {
			if v, ok := empty.evalCty(d.def); ok {
				defaults[name] = v
			}
		}
	}

	calls := ev.callers[dir]
	if len(calls) == 0 {
		maps := autoVarValues(ev.dirs[dir], empty)
		for name, d := range declared {
			v := defaults[name]
			if fv, ok := maps[name]; ok {
				v = fv
			}
			out[name] = d.constrain(v)
		}
		return out
	}
	for name, d := range declared {
		var agreed cty.Value
		for i, call := range calls {
			v := defaults[name]
			if attr, ok := call.body.Attributes[name]; ok {
				v = cty.DynamicVal
				if cv, ok := ev.scope(call.dir, depth+1).evalCty(attr.Expr); ok {
					v = cv
				}
			}
			v = d.constrain(v)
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
// order (varFileOrder), a later file overriding an earlier one.
func autoVarValues(files []moduleFile, empty *scope) map[string]cty.Value {
	out := map[string]cty.Value{}
	for _, mf := range varFileOrder(files) {
		for name, v := range mf.jsonVars {
			out[name] = v
		}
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
		if root, name, ok := rootReference(t); root == "local" && ok {
			out = append(out, name)
		}
	}
	return out
}

// rootReference names the variable or local a traversal reads: its root, and
// the name after it, by attribute (var.x) or literal key (var["x"]). ok is
// false when the root is read whole or by a computed key, so every name may be
// read.
func rootReference(t hcl.Traversal) (root, name string, ok bool) {
	if len(t) == 0 {
		return "", "", false
	}
	r, isRoot := t[0].(hcl.TraverseRoot)
	if !isRoot {
		return "", "", false
	}
	if len(t) < 2 {
		return r.Name, "", false
	}
	switch step := t[1].(type) {
	case hcl.TraverseAttr:
		return r.Name, step.Name, true
	case hcl.TraverseIndex:
		if step.Key.Type() == cty.String && step.Key.IsKnown() && !step.Key.IsNull() {
			return r.Name, step.Key.AsString(), true
		}
	}
	return r.Name, "", false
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
	if hasFor(expr) || outOfBounds(expr) {
		return cty.NilVal, false
	}
	cost := 0
	vars, locals := map[string]cty.Value{}, map[string]cty.Value{}
	for _, t := range expr.Variables() {
		root, name, ok := rootReference(t)
		switch {
		case root == "var" && !ok:
			// The whole var object: var["x"] by a non-literal key, (var).x.
			for n, v := range s.vars {
				vars[n] = v
				cost += s.varSize[n]
			}
		case root == "var":
			if v, found := s.vars[name]; found {
				vars[name] = v
				cost += s.varSize[name]
			}
		case root == "local" && !ok:
			for n, v := range s.locals {
				locals[n] = v
				cost += s.localSize[n]
			}
		case root == "local":
			if v, found := s.locals[name]; found {
				locals[name] = v
				cost += s.localSize[name]
			}
		}
	}
	if cost > maxEvalInput || !s.meter.charge(cost+1) {
		return cty.NilVal, false
	}
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"var":       cty.ObjectVal(vars),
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
	if !s.meter.charge(size) || !v.IsWhollyKnown() || size > maxValueBytes || elementCount(v) > maxElements || numberOutOfRange(v) {
		return cty.NilVal, false
	}
	return v, true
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
		case v.Type() == cty.Number:
			if numberOutOfRange(v) {
				n += maxValueBytes + 1 // its decimal text alone can be megabytes
			} else {
				n += 8
			}
		case v.Type() == cty.Bool:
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
		// A fraction, or an integer past int64, is not truncated into a
		// different decided value (count = 0.5 is not 0): it is unknown.
		i, acc := v.AsBigFloat().Int64()
		if acc != big.Exact {
			return Value{}, false
		}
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
