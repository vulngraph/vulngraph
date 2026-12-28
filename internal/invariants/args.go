package invariants

import (
	"fmt"
	"slices"
	"strings"
)

// MaxCallsPerSurface caps the argument combinations one tool or route gets.
const MaxCallsPerSurface = 20

// defaultIntMax is used for an integer argument whose schema states no
// maximum.
const defaultIntMax = 200

// idArgs are argument names that take an asset or resource id.
var idArgs = []string{"identifier", "id", "asset_id", "resource_id", "target_id", "subject_id", "image", "repo", "account"}

// Param is one argument: an MCP input schema property or an OpenAPI query
// parameter, reduced to what generation needs.
type Param struct {
	Name     string
	Type     string // string, integer, number, boolean, array
	Enum     []string
	Max      int
	Required bool
}

// ParamsFromSchema reads an MCP tool's inputSchema.
func ParamsFromSchema(schema map[string]any) []Param {
	props, _ := schema["properties"].(map[string]any)
	required := map[string]bool{}
	if req, ok := schema["required"].([]any); ok {
		for _, r := range req {
			required[fmt.Sprint(r)] = true
		}
	}
	names := make([]string, 0, len(props))
	for n := range props {
		names = append(names, n)
	}
	slices.Sort(names)
	var out []Param
	for _, n := range names {
		p, _ := props[n].(map[string]any)
		param := Param{Name: n, Required: required[n]}
		param.Type, _ = p["type"].(string)
		if enum, ok := p["enum"].([]any); ok {
			for _, e := range enum {
				param.Enum = append(param.Enum, fmt.Sprint(e))
			}
		}
		if items, ok := p["items"].(map[string]any); ok && param.Type == "array" {
			if enum, ok := items["enum"].([]any); ok {
				for _, e := range enum {
					param.Enum = append(param.Enum, fmt.Sprint(e))
				}
			}
		}
		if m, ok := p["maximum"].(float64); ok {
			param.Max = int(m)
		}
		out = append(out, param)
	}
	return out
}

// Values are the values one argument is tried with. ids are the manifest
// subjects' assets (and their twins'). nil means "omit the argument".
func (p Param) Values(ids []string) []any {
	var out []any
	if !p.Required {
		out = append(out, nil)
	}
	switch {
	case len(p.Enum) > 0:
		for _, e := range p.Enum {
			if p.Type == "array" {
				out = append(out, []any{e})
			} else {
				out = append(out, e)
			}
		}
	case p.Type == "integer" || p.Type == "number":
		limit := p.Max
		if limit == 0 {
			limit = defaultIntMax
		}
		out = append(out, 1, limit)
	case p.Type == "string" && slices.Contains(idArgs, p.Name), strings.HasSuffix(p.Name, "_id") && p.Type == "string":
		for _, id := range ids {
			out = append(out, id)
		}
	case p.Type == "boolean" && !p.Required:
		out = append(out, true)
	}
	if p.Required && len(out) == 0 {
		out = append(out, "")
	}
	return out
}

// Combinations are the argument sets a surface is called with: every value
// of every argument once against the others' first values, then the pairs of
// the first two varied arguments, capped at MaxCallsPerSurface. A required
// argument with no value it can be given yields no call at all. known gives
// the values of arguments the schema cannot (a finding id the estate holds,
// a Cypher query), by name.
func Combinations(params []Param, ids []string, known map[string][]any) []map[string]any {
	values := make([][]any, len(params))
	for i, p := range params {
		values[i] = p.Values(ids)
		if k, ok := known[p.Name]; ok {
			values[i] = k
			if !p.Required {
				values[i] = append([]any{nil}, k...)
			}
		}
		if p.Required && len(values[i]) == 1 && values[i][0] == "" {
			return nil
		}
	}
	base := func() map[string]any {
		m := map[string]any{}
		for i, p := range params {
			if v := values[i][0]; v != nil {
				m[p.Name] = v
			}
		}
		return m
	}
	seen := map[string]bool{}
	var out []map[string]any
	add := func(m map[string]any) {
		key := fmt.Sprint(m)
		if !seen[key] && len(out) < MaxCallsPerSurface {
			seen[key] = true
			out = append(out, m)
		}
	}
	add(base())
	var varied []int
	for i := range params {
		if len(values[i]) > 1 {
			varied = append(varied, i)
		}
		for _, v := range values[i][1:] {
			m := base()
			if v == nil {
				delete(m, params[i].Name)
			} else {
				m[params[i].Name] = v
			}
			add(m)
		}
	}
	if len(varied) >= 2 {
		a, b := varied[0], varied[1]
		for _, va := range values[a][1:] {
			for _, vb := range values[b][1:] {
				m := base()
				m[params[a].Name], m[params[b].Name] = va, vb
				add(m)
			}
		}
	}
	return out
}

// Target is the asset an argument set is about, "" when none.
func Target(args map[string]any) string {
	for _, k := range idArgs {
		if s, ok := args[k].(string); ok && s != "" {
			return s
		}
	}
	for k, v := range args {
		if s, ok := v.(string); ok && strings.HasSuffix(k, "_id") {
			return s
		}
	}
	return ""
}
