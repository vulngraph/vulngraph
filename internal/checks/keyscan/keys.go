package keyscan

import (
	"go/ast"
	"go/token"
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
// A name the body declares again is not the parameter, so it is not bound, and
// a call through a local of the same name as a package func is not that func.
//
// strict is for the evaluability hooks (Conclusive, Settles), whose keys a
// consumer keeps when it projects an asset's metadata, so a missed key strips
// the hook's evidence. In strict mode every read the walk cannot follow makes
// the result dynamic instead of leaving the key set short: a Metadata use other
// than an index by a literal or a bound parameter (an alias, the map passed to
// a helper, a range over it), the asset used anywhere but in a field read, a
// Metadata index or an argument to a package func, and a method call whose
// receiver mentions the asset (a.tier(), view(a).tier()).
func (s *scanner) keysIn(body *ast.BlockStmt, ftype *ast.FuncType, bound map[string][]string, seen map[string]bool, strict bool) ([]string, bool) {
	if body == nil {
		return nil, true
	}
	locals := declaredNames(body)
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
			if strict && assets[node.Name] && !assetUseFollowed(node, parent, grand, s.funcs, locals) {
				dynamic = true
			}
		case *ast.CallExpr:
			switch fun := node.Fun.(type) {
			case *ast.Ident:
				fd, ok := s.funcs[fun.Name]
				if !ok || locals[fun.Name] {
					return true // builtin, imported or local: strict mode judges its arguments as asset uses
				}
				sub, subDyn := s.callKeys(fd, fun.Name, node.Args, seen, strict)
				keys = append(keys, sub...)
				dynamic = dynamic || subDyn
			case *ast.SelectorExpr:
				if pkg, ok := fun.X.(*ast.Ident); ok && s.imports[pkg.Name] && !locals[pkg.Name] {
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

// assetUseFollowed reports whether an occurrence of the asset is one the walk
// follows: a field read (a.Type, a.Metadata[...] — the Metadata index is
// judged on its own), an argument to a package func the walk descends into,
// or the asset's own declaration.
func assetUseFollowed(id *ast.Ident, parent, grand ast.Node, funcs map[string]*ast.FuncDecl, locals map[string]bool) bool {
	switch p := parent.(type) {
	case *ast.Field:
		return true
	case *ast.SelectorExpr:
		if p.X != id {
			return true // the selected name, not the asset
		}
		call, ok := grand.(*ast.CallExpr)
		return !ok || call.Fun != p // a.Type is a read; a.tier() is a method call
	case *ast.CallExpr:
		fun, ok := p.Fun.(*ast.Ident)
		if !ok || p.Fun == id {
			return false
		}
		_, pkg := funcs[fun.Name]
		return pkg && !locals[fun.Name]
	}
	return false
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

// declaredNames are the names a body declares itself (:=, var, range
// variables, func literal parameters): within it they shadow both a bound
// parameter and a package func of the same name.
func declaredNames(body *ast.BlockStmt) map[string]bool {
	out := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			if v.Tok == token.DEFINE {
				for _, l := range v.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						out[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			for _, id := range v.Names {
				out[id.Name] = true
			}
		case *ast.RangeStmt:
			if v.Tok == token.DEFINE {
				for _, e := range []ast.Expr{v.Key, v.Value} {
					if id, ok := e.(*ast.Ident); ok {
						out[id.Name] = true
					}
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
// only where the callee indexes Metadata with that parameter (keysIn).
func (s *scanner) callKeys(fd *ast.FuncDecl, name string, args []ast.Expr, seen map[string]bool, strict bool) ([]string, bool) {
	if seen[name] {
		return nil, false
	}
	seen[name] = true
	defer delete(seen, name)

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
