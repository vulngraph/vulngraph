package graphnative

import "fmt"

// maxValueDepth bounds how deeply lists and structs nest. Every walk over
// a value (its size, its text, a comparison, a grouping key, the result
// conversion) recurses once a level, so a value built a level at a time
// (list_reduce(…, (acc, y) -> [acc])) would otherwise outgrow the
// goroutine stack, a fatal error no recover catches. A value is refused
// when it is built past the cap, and each walk refuses one past it too.
const maxValueDepth = 64

// listVal is a LIST value. depth is 1 for a list of scalars and 1 + its
// deepest element's otherwise, kept on the value so a list built from
// others learns its depth from its elements alone.
type listVal struct {
	items []any
	depth int
}

// depthOf is how deeply v nests: 0 for a scalar, node or rel.
func depthOf(v any) int {
	switch x := v.(type) {
	case *listVal:
		return x.depth
	case *structVal:
		return x.depth
	case *pathVal:
		return 1 // its nodes and rels, as a list holds them
	}
	return 0
}

// innerDepth is the depth of vals' deepest value.
func innerDepth(vals []any) int {
	d := 0
	for _, v := range vals {
		d = max(d, depthOf(v))
	}
	return d
}

// nestedDepth is the depth of a list or struct holding vals, refused past
// maxValueDepth.
func nestedDepth(vals []any) int {
	d := innerDepth(vals) + 1
	checkDepth(d)
	return d
}

// errTooDeep refuses a parameter nested past maxValueDepth.
var errTooDeep = fmt.Errorf("value nested deeper than %d levels", maxValueDepth)

// checkDepth refuses a value, or a walk, d levels deep past the cap.
func checkDepth(d int) {
	if d > maxValueDepth {
		fail(ClassResourceLimit, "Runtime exception: value nested deeper than %d levels.", maxValueDepth)
	}
}

// newList is a list of items, whatever they hold.
func newList(items []any) *listVal { return &listVal{items: items, depth: nestedDepth(items)} }

// flatList is a list of scalars (strings, numbers, nodes, rels).
func flatList(items []any) *listVal { return &listVal{items: items, depth: 1} }

// subList is a list of items taken from lists of at most depth levels: a
// slice, a sort or a concatenation nests no deeper than its inputs.
func subList(items []any, depth int) *listVal { return &listVal{items: items, depth: depth} }

// newStruct is a struct of keys and vals.
func newStruct(keys []string, vals []any) *structVal {
	return &structVal{keys: keys, vals: vals, depth: nestedDepth(vals)}
}

// emptyList is a new list with no items.
func emptyList() *listVal { return flatList([]any{}) }

// concatLists is a's items then c's.
func concatLists(a, c *listVal) *listVal {
	items := make([]any, 0, len(a.items)+len(c.items))
	return subList(append(append(items, a.items...), c.items...), max(a.depth, c.depth))
}
