package mcp

import (
	"fmt"
	"slices"
	"strings"
)

// checkArgs holds a tools/call to the arguments the tool declares. A key the
// schema does not name is refused, never dropped: list_findings given asset_id
// (its filter is resource_id) would otherwise answer estate-wide, and the
// client would report that page as the asset's.
//
// An optional string argument sent as "" is refused too. Its handler reads ""
// as "no filter", which is not what a caller who sent must_fix_class "" meant
// (the unclassified findings are the class "unknown"). cursor is exempt: an
// empty cursor is the first page, the same as none.
//
// A string argument sent as another type is refused here too, before a
// handler's type assertion reads it as "": get_finding_context answered
// finding_id 5 with 'no finding ""'.
func checkArgs(t tool, args map[string]any) error {
	props, _ := t.InputSchema["properties"].(map[string]any)
	required := map[string]bool{}
	switch req := t.InputSchema["required"].(type) {
	case []string:
		for _, k := range req {
			required[k] = true
		}
	case []any:
		for _, k := range req {
			if s, ok := k.(string); ok {
				required[s] = true
			}
		}
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		prop, ok := props[k].(map[string]any)
		if !ok {
			return fmt.Errorf("%w: %s takes no argument %q; valid arguments: %s", errInvalidParams, t.Name, k, validArgs(props))
		}
		s, isStr := args[k].(string)
		if prop["type"] == "string" && args[k] != nil && !isStr {
			return fmt.Errorf("%w: %s must be a string", errInvalidParams, k)
		}
		if isStr && s == "" && prop["type"] == "string" && !required[k] && k != "cursor" {
			return fmt.Errorf("%w: %s is empty; omit it to apply no %s filter", errInvalidParams, k, k)
		}
	}
	return nil
}

func validArgs(props map[string]any) string {
	if len(props) == 0 {
		return "(none)"
	}
	names := make([]string, 0, len(props))
	for k := range props {
		names = append(names, k)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}
