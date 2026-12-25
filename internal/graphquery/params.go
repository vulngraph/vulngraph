package graphquery

import (
	"fmt"
	"sort"
	"strings"
)

// SafeParamValue reports whether a parameter value may be written into a
// Cypher template as a quoted literal: it is non-empty and every character is
// one an asset id uses (letters, digits, : / _ - . @), so it can never close the
// quote or add a clause.
func SafeParamValue(v string) bool {
	if v == "" {
		return false
	}
	for _, c := range v {
		if !isIDChar(c) {
			return false
		}
	}
	return true
}

func isIDChar(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == ':' || c == '/' || c == '_' ||
		c == '-' || c == '.' || c == '@'
}

// BindParam replaces every $name placeholder in query with val as a quoted
// string literal. A placeholder is $name not followed by another identifier
// character, so binding $id leaves $id_list alone. The caller checks val with
// SafeParamValue first.
func BindParam(query, name, val string) string {
	placeholder := "$" + name
	var b strings.Builder
	for i := 0; i < len(query); {
		end := i + len(placeholder)
		if end <= len(query) && query[i:end] == placeholder && (end == len(query) || !isIdentByte(query[end])) {
			b.WriteByte('\'')
			b.WriteString(val)
			b.WriteByte('\'')
			i = end
			continue
		}
		b.WriteByte(query[i])
		i++
	}
	return b.String()
}

func isIdentByte(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// BindParams binds every parameter a template declares from provided. A
// declared parameter that is missing or empty, a value that is not ID-safe, and
// a provided name the template does not declare are each an error naming the
// parameter, so a caller learns exactly what to pass.
func BindParams(query string, declared []string, provided map[string]string) (string, error) {
	want := make(map[string]bool, len(declared))
	for _, name := range declared {
		want[name] = true
		val := provided[name]
		if val == "" {
			return "", fmt.Errorf("missing parameter %q (the query takes: %s)", name, paramList(declared))
		}
		if !SafeParamValue(val) {
			return "", fmt.Errorf("parameter %q has a character an asset id never holds; only letters, digits and : / _ - . @ are accepted", name)
		}
		query = BindParam(query, name, val)
	}
	extra := make([]string, 0, len(provided))
	for name := range provided {
		if !want[name] {
			extra = append(extra, name)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		quoted := make([]string, len(extra))
		for i, name := range extra {
			quoted[i] = fmt.Sprintf("%q", name)
		}
		return "", fmt.Errorf("unknown parameter %s (the query takes: %s)", strings.Join(quoted, ", "), paramList(declared))
	}
	return query, nil
}

func paramList(names []string) string {
	if len(names) == 0 {
		return "no parameters"
	}
	return strings.Join(names, ", ")
}
