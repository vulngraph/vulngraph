package graphnative

// funcs_props.go — functions over a node's or rel's properties.

// bindProperties is PROPERTIES(list, 'key'): the key's value of each node
// or rel in the list. A key outside the elements' property set is refused
// (measured: nodes(r) of a projecting recursive filter keeps only the
// projected keys).
func bindProperties(b *binder, args []*cexpr) *cexpr {
	l, key := args[0], args[1]
	if l.k != tList || (l.elem != tNode && l.elem != tRel) {
		fail(ClassRejected, "Binder exception: Function PROPERTIES did not receive correct arguments:\nActual:   (%s,%s)", l.k, key.k)
	}
	name, ok := key.val.(string)
	if !key.konst || !ok {
		fail(ClassRejected, "Binder exception: Expected literal input as the second argument for PROPERTIES().")
	}
	k := tAny
	if l.elemSet > 0 {
		s := b.sets.list[l.elemSet-1]
		found := false
		for _, n := range s.names {
			found = found || n == name
		}
		if !found {
			fail(ClassRejected, "Binder exception: Invalid property name: %s.", name)
		}
	}
	e := &cexpr{k: tList, elem: k, eval: func(r *runner, row []any) any {
		v := l.eval(r, row)
		if v == nil {
			return nil
		}
		items := v.(*listVal).items
		r.checkTransient(slotsBytes(len(items)) + (stringBytes+wordBytes)*int64(len(items)))
		out := make([]any, len(items))
		for i, it := range items {
			r.tick()
			out[i] = elementProp(r, it, name)
		}
		return flatList(out)
	}}
	e.name = nameOf("PROPERTIES(", l.name, ","+name+")")
	return e
}

// elementProp is key's value on a node or rel, rendered with its property
// set: NULL when the set has no such key.
func elementProp(r *runner, v any, key string) any {
	switch x := v.(type) {
	case nodeRef:
		s := r.sets.list[x.set]
		for i, n := range s.names {
			if n == key && s.idx[x.t] != nil && s.idx[x.t][i] >= 0 {
				return nodeProp(r.snap, r.cat, x, s.idx[x.t][i])
			}
		}
	case relRef:
		s := r.sets.list[x.set]
		for i, n := range s.names {
			if n == key && s.idx[x.t] != nil && s.idx[x.t][i] >= 0 {
				return relProp(r.snap, r.cat, x, s.idx[x.t][i])
			}
		}
	}
	return nil
}
