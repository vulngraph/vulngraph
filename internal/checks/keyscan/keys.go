package keyscan

import (
	"go/ast"
	"go/token"
	"maps"
	"strconv"
)

// The metadata-key walk: which asset metadata keys a predicate or an
// evaluability hook reads.

// hookKeys is keysOf, in strict mode, for an evaluability hook, which may also
// be a call to a package-level func that returns the hook
// (ociEventConclusive("4.3")): the call's literal arguments are bound and the
// whole body, the returned closure included, is walked.
func (s *scanner) hookKeys(e ast.Expr) ([]string, bool) {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return s.keysOf(e, map[string]bool{}, true)
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		return nil, true
	}
	fd, ok := s.funcs[id.Name]
	if !ok {
		return nil, true
	}
	return s.callKeys(fd, id.Name, call.Args, map[string]bool{}, true)
}

// keysOf walks an expression (a func literal, or an identifier naming a
// package-level func) and returns every metadata key it reads. strict is the
// evaluability-hook mode (see keysIn).
func (s *scanner) keysOf(e ast.Expr, seen map[string]bool, strict bool) ([]string, bool) {
	switch v := e.(type) {
	case *ast.FuncLit:
		return s.keysIn(v.Body, v.Type, nil, seen, strict)
	case *ast.Ident:
		fd, ok := s.funcs[v.Name]
		if !ok {
			return nil, true // not a package-level func — unanalysable
		}
		if seen[v.Name] {
			return nil, false
		}
		seen[v.Name] = true
		return s.keysIn(fd.Body, fd.Type, nil, seen, strict)
	default:
		return nil, true
	}
}

// keysIn walks a function body. bound maps a parameter name to the string
// literals the caller passed for it, so a helper that indexes Metadata with its
// own parameter (observedNone(a, "encryption")) still resolves to a real key.
// A name the body declares again or reassigns (=, +=, ++, &k) is not the
// caller's value, so it is not bound, and a call through a local of the same
// name as a package func is not that func.
//
// strict is for the evaluability hooks (Conclusive, Settles), whose keys a
// consumer keeps when it projects an asset's metadata, so a missed key strips
// the hook's evidence. In strict mode every read the walk cannot follow makes
// the result dynamic instead of leaving the key set short: a Metadata use other
// than an index by a literal or a bound parameter (an alias, the map passed to
// a helper, a range over it), the asset used anywhere but in a field read, a
// Metadata index or an argument to a package func, and a method call whose
// receiver mentions the asset (a.tier(), view(a).tier()). The asset's fields
// other than Type, Provider and Metadata are unfollowable too: a compliance
// sample carries only those, so a hook reading a.Name or a.Tags would judge
// a sample that lacks them.
func (s *scanner) keysIn(body *ast.BlockStmt, ftype *ast.FuncType, bound map[string][]string, seen map[string]bool, strict bool) ([]string, bool) {
	if body == nil {
		return nil, true
	}
	locals := declaredNames(body)
	// shadow adds the func's own parameters: a parameter named like a package
	// func (pick func(Asset) string) is not that func when called. It is not
	// used for binding, since bound names are those parameters.
	shadow := maps.Clone(locals)
	for _, n := range funcTypeParams(ftype) {
		shadow[n] = true
	}
	assets := assetParams(ftype, body)
	indexKeys := func(idx ast.Expr) ([]string, bool) {
		switch v := idx.(type) {
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				if k, err := strconv.Unquote(v.Value); err == nil {
					return []string{k}, true
				}
			}
		case *ast.Ident:
			if vals, ok := bound[v.Name]; ok && !locals[v.Name] {
				return vals, true
			}
		}
		return nil, false
	}
	var keys []string
	dynamic := false
	var stack []ast.Node
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		var parent, grand ast.Node
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		if len(stack) > 1 {
			grand = stack[len(stack)-2]
		}
		stack = append(stack, n)
		switch node := n.(type) {
		case *ast.IndexExpr:
			if !isMetadataSelector(node.X) {
				return true
			}
			k, ok := indexKeys(node.Index)
			if !ok {
				dynamic = true
				return true
			}
			keys = append(keys, k...)
		case *ast.SelectorExpr:
			if strict && node.Sel.Name == "Metadata" {
				ix, ok := parent.(*ast.IndexExpr)
				if !ok || ix.X != node {
					dynamic = true
				}
			}
		case *ast.Ident:
			if strict && assets[node.Name] && !assetUseFollowed(node, parent, grand, s.funcs, shadow) {
				dynamic = true
			}
		case *ast.CallExpr:
			switch fun := node.Fun.(type) {
			case *ast.Ident:
				fd, ok := s.funcs[fun.Name]
				if !ok || shadow[fun.Name] {
					return true // builtin, imported or local: strict mode judges its arguments as asset uses
				}
				sub, subDyn := s.callKeys(fd, fun.Name, node.Args, seen, strict)
				keys = append(keys, sub...)
				dynamic = dynamic || subDyn
			case *ast.SelectorExpr:
				if pkg, ok := fun.X.(*ast.Ident); ok && s.imports[pkg.Name] && !shadow[pkg.Name] {
					return true // imported call: an asset argument is judged as an asset use
				}
				if strict && mentions(fun.X, assets) {
					dynamic = true // a method on the asset or on a view of it
				}
			}
		}
		return true
	})
	return keys, dynamic
}

// sampledAssetFields are the asset fields a compliance sample carries; a hook
// may read no other.
var sampledAssetFields = map[string]bool{"Type": true, "Provider": true, "Metadata": true}

// assetUseFollowed reports whether an occurrence of the asset is one the walk
// follows: a read of a sampled field (a.Type, a.Metadata[...] — the Metadata
// index is judged on its own), an argument to a package func the walk descends
// into whose parameter is the asset, or the asset's own declaration. A method
// value (f := a.tier) is a selector of no sampled field.
func assetUseFollowed(id *ast.Ident, parent, grand ast.Node, funcs map[string]*ast.FuncDecl, locals map[string]bool) bool {
	switch p := parent.(type) {
	case *ast.Field:
		return true
	case *ast.SelectorExpr:
		if p.X != id {
			return true // the selected name, not the asset
		}
		if call, ok := grand.(*ast.CallExpr); ok && call.Fun == p {
			return false // a.tier() is a method call
		}
		return sampledAssetFields[p.Sel.Name]
	case *ast.CallExpr:
		fun, ok := p.Fun.(*ast.Ident)
		if !ok || p.Fun == id || locals[fun.Name] {
			return false
		}
		fd, pkg := funcs[fun.Name]
		if !pkg {
			return false
		}
		types := paramTypes(fd)
		for i, arg := range p.Args {
			if arg == id {
				return i < len(types) && isAssetType(types[i]) // passed as any or an alias is untracked
			}
		}
	}
	return false
}

// paramTypes flattens a func's parameter types in declaration order, one per
// parameter name, aligned with paramNames.
func paramTypes(fd *ast.FuncDecl) []ast.Expr {
	var out []ast.Expr
	if fd.Type.Params == nil {
		return out
	}
	for _, f := range fd.Type.Params.List {
		n := len(f.Names)
		if n == 0 {
			n = 1
		}
		for range n {
			out = append(out, f.Type)
		}
	}
	return out
}

// mentions reports whether e contains an identifier naming an asset.
func mentions(e ast.Node, assets map[string]bool) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && assets[id.Name] {
			found = true
		}
		return !found
	})
	return found
}

// assetParams names every parameter, of the func itself or of a func literal
// inside it, whose type is the asset (Asset, asset.Asset or a pointer to one).
func assetParams(ftype *ast.FuncType, body *ast.BlockStmt) map[string]bool {
	out := map[string]bool{}
	add := func(ft *ast.FuncType) {
		if ft == nil || ft.Params == nil {
			return
		}
		for _, f := range ft.Params.List {
			if !isAssetType(f.Type) {
				continue
			}
			for _, n := range f.Names {
				out[n.Name] = true
			}
		}
	}
	add(ftype)
	ast.Inspect(body, func(n ast.Node) bool {
		if fl, ok := n.(*ast.FuncLit); ok {
			add(fl.Type)
		}
		return true
	})
	return out
}

func isAssetType(e ast.Expr) bool {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name == "Asset"
	case *ast.SelectorExpr:
		return t.Sel.Name == "Asset"
	}
	return false
}

// declaredNames are the names a body declares or changes itself (:=, var,
// range variables, func literal parameters, any assignment, ++ and --, and
// taking the address): within it they no longer hold the caller's value, so
// they shadow both a bound parameter and a package func of the same name.
func declaredNames(body *ast.BlockStmt) map[string]bool {
	out := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			for _, l := range v.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					out[id.Name] = true
				}
			}
		case *ast.IncDecStmt:
			if id, ok := v.X.(*ast.Ident); ok {
				out[id.Name] = true
			}
		case *ast.UnaryExpr:
			if id, ok := v.X.(*ast.Ident); ok && v.Op == token.AND {
				out[id.Name] = true
			}
		case *ast.ValueSpec:
			for _, id := range v.Names {
				out[id.Name] = true
			}
		case *ast.RangeStmt:
			// for k := range and for k = range alike: either way k stops
			// holding the caller's value.
			for _, e := range []ast.Expr{v.Key, v.Value} {
				if id, ok := e.(*ast.Ident); ok {
					out[id.Name] = true
				}
			}
		case *ast.FuncLit:
			if v.Type.Params != nil {
				for _, f := range v.Type.Params.List {
					for _, id := range f.Names {
						out[id.Name] = true
					}
				}
			}
		}
		return true
	})
	return out
}

// callKeys resolves a call to a package-level func, binding string-literal
// arguments to their parameter names before descending. A bound value is a key
// only where the callee indexes Metadata with that parameter (keysIn). A
// recursive call is cut only when it repeats a call already on the walk with
// the same literals; re-entered with different ones it can read other keys.
func (s *scanner) callKeys(fd *ast.FuncDecl, name string, args []ast.Expr, seen map[string]bool, strict bool) ([]string, bool) {
	call := name
	for _, a := range args {
		if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			call += "\x00" + lit.Value
		} else {
			call += "\x00_"
		}
	}
	if seen[call] {
		return nil, false
	}
	memoKey := call
	if strict {
		memoKey += "\x00strict"
	}
	if r, ok := s.memo[memoKey]; ok {
		return r.keys, r.dynamic
	}
	seen[call] = true
	defer delete(seen, call)
	keys, dynamic := s.boundCallKeys(fd, args, seen, strict)
	s.memo[memoKey] = memoResult{keys: keys, dynamic: dynamic}
	return keys, dynamic
}

// memoResult is one completed callKeys walk. Scan resets the memo for every
// check, so a result that a recursion cut left without the keys of a call
// still on the walk is only ever reused inside the walk that collects them.
type memoResult struct {
	keys    []string
	dynamic bool
}

// boundCallKeys binds the literal arguments of a call to fd and walks its body.
func (s *scanner) boundCallKeys(fd *ast.FuncDecl, args []ast.Expr, seen map[string]bool, strict bool) ([]string, bool) {
	bound := map[string][]string{}
	for i, pname := range paramNames(fd) {
		if i >= len(args) {
			break
		}
		lit, ok := args[i].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			continue
		}
		if v, err := strconv.Unquote(lit.Value); err == nil {
			bound[pname] = append(bound[pname], v)
		}
	}
	return s.keysIn(fd.Body, fd.Type, bound, seen, strict)
}

// funcTypeParams are a func type's parameter names.
func funcTypeParams(ft *ast.FuncType) []string {
	var out []string
	if ft == nil || ft.Params == nil {
		return out
	}
	for _, f := range ft.Params.List {
		for _, n := range f.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

// paramNames flattens a func's parameter names in declaration order ("_" and
// unnamed params included as placeholders so positions stay aligned).
func paramNames(fd *ast.FuncDecl) []string {
	var out []string
	if fd.Type.Params == nil {
		return out
	}
	for _, f := range fd.Type.Params.List {
		if len(f.Names) == 0 {
			out = append(out, "")
			continue
		}
		for _, n := range f.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

// isMetadataSelector reports whether e is an X.Metadata selector.
func isMetadataSelector(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Metadata"
}
