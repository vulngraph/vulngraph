package invariants

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

// Spec is the loaded OpenAPI contract.
type Spec struct{ doc *openapi3.T }

// LoadSpec loads openapi/openapi.yaml with its domain files.
func LoadSpec(root string) (Spec, error) {
	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = true
	doc, err := loader.LoadFromFile(filepath.Join(root, "openapi/openapi.yaml"))
	if err != nil {
		return Spec{}, fmt.Errorf("LoadSpec: %w", err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		return Spec{}, fmt.Errorf("LoadSpec: %w", err)
	}
	return Spec{doc: doc}, nil
}

func (s Spec) get(route string) *openapi3.Operation {
	item := s.doc.Paths.Value(route)
	if item == nil {
		return nil
	}
	return item.Get
}

// HasGET reports whether the route documents a GET.
func (s Spec) HasGET(route string) bool { return s.get(route) != nil }

// QueryParams are the GET's documented query parameters.
func (s Spec) QueryParams(route string) []string {
	op := s.get(route)
	if op == nil {
		return nil
	}
	var out []string
	for _, p := range op.Parameters {
		if p.Value != nil && p.Value.In == "query" {
			out = append(out, p.Value.Name)
		}
	}
	slices.Sort(out)
	return out
}

// QueryParamDefs are the GET's query parameters as argument definitions.
func (s Spec) QueryParamDefs(route string) []Param {
	op := s.get(route)
	if op == nil {
		return nil
	}
	var out []Param
	for _, ref := range op.Parameters {
		p := ref.Value
		if p == nil || p.In != "query" {
			continue
		}
		param := Param{Name: p.Name, Required: p.Required}
		if p.Schema != nil && p.Schema.Value != nil {
			sc := p.Schema.Value
			if sc.Type != nil && len(sc.Type.Slice()) > 0 {
				param.Type = sc.Type.Slice()[0]
			}
			for _, e := range sc.Enum {
				param.Enum = append(param.Enum, fmt.Sprint(e))
			}
			if sc.Items != nil && sc.Items.Value != nil {
				for _, e := range sc.Items.Value.Enum {
					param.Enum = append(param.Enum, fmt.Sprint(e))
				}
			}
			if sc.Max != nil {
				param.Max = int(*sc.Max)
			}
		}
		out = append(out, param)
	}
	slices.SortFunc(out, func(a, b Param) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// ValuePath is one JSON path in a response and its schema type.
type ValuePath struct {
	Path string
	Type string // number, array, boolean, string or object
}

// FieldPaths are every property of the GET's 2xx JSON responses with its
// type.
func (s Spec) FieldPaths(route string) []ValuePath { return s.paths(route, nil) }

// ValuePaths are the numeric and array properties of the GET's 2xx JSON
// responses: the values K4 requires a knownness class for. Array items are
// written [*] and map values .*; a schema reached twice on one path (a
// recursive type) stops there.
func (s Spec) ValuePaths(route string) []ValuePath {
	return s.paths(route, []string{"number", "array"})
}

func (s Spec) paths(route string, only []string) []ValuePath {
	op := s.get(route)
	if op == nil || op.Responses == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []ValuePath
	for code, resp := range op.Responses.Map() {
		n, err := strconv.Atoi(code)
		if err != nil || n < 200 || n > 299 || resp.Value == nil {
			continue
		}
		media := resp.Value.Content.Get("application/json")
		if media == nil || media.Schema == nil {
			continue
		}
		walk(media.Schema, "", map[*openapi3.Schema]bool{}, func(p ValuePath) {
			if (only == nil || slices.Contains(only, p.Type)) && !seen[p.Path] {
				seen[p.Path] = true
				out = append(out, p)
			}
		})
	}
	slices.SortFunc(out, func(a, b ValuePath) int { return strings.Compare(a.Path, b.Path) })
	return out
}

func walk(ref *openapi3.SchemaRef, path string, stack map[*openapi3.Schema]bool, emit func(ValuePath)) {
	if ref == nil || ref.Value == nil {
		return
	}
	sc := ref.Value
	if stack[sc] {
		return
	}
	stack[sc] = true
	defer delete(stack, sc)
	for _, group := range [][]*openapi3.SchemaRef{sc.AllOf, sc.OneOf, sc.AnyOf} {
		for _, sub := range group {
			walk(sub, path, stack, emit)
		}
	}
	types := []string{}
	if sc.Type != nil {
		types = sc.Type.Slice()
	}
	switch {
	case slices.Contains(types, "array"):
		emit(ValuePath{Path: rooted(path), Type: "array"})
		walk(sc.Items, path+"[*]", stack, emit)
		return
	case slices.Contains(types, "integer") || slices.Contains(types, "number"):
		emit(ValuePath{Path: rooted(path), Type: "number"})
		return
	}
	switch {
	case slices.Contains(types, "boolean"):
		emit(ValuePath{Path: rooted(path), Type: "boolean"})
		return
	case slices.Contains(types, "string"):
		emit(ValuePath{Path: rooted(path), Type: "string"})
		return
	case path != "":
		emit(ValuePath{Path: path, Type: "object"})
	}
	for name, prop := range sc.Properties {
		walk(prop, join(path, name), stack, emit)
	}
	if ap := sc.AdditionalProperties.Schema; ap != nil {
		walk(ap, join(path, "*"), stack, emit)
	}
}

// rooted names the response root "$", so a bare array or number response is
// classified like any field.
func rooted(path string) string {
	if path == "" {
		return "$"
	}
	return path
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}
