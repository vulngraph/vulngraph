package mcp

import (
	"fmt"
	"net/url"
	"strconv"
)

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

// listArgs names the optional arguments of a list tool by type, so the tool
// can hand them to the same query parser the REST list endpoint uses.
type listArgs struct {
	strs  []string
	bools []string
	ints  []string
}

// query turns the arguments into the URL query the REST handler would have
// received. A present argument of the wrong type is invalid params, never
// ignored: the caller trusts that the page it got is the page it asked for.
func (l listArgs) query(args map[string]any) (url.Values, error) {
	q := url.Values{}
	for _, k := range l.strs {
		switch v := args[k].(type) {
		case nil:
		case string:
			q.Set(k, v)
		default:
			return nil, fmt.Errorf("%w: %s must be a string", errInvalidParams, k)
		}
	}
	for _, k := range l.bools {
		switch v := args[k].(type) {
		case nil:
		case bool:
			q.Set(k, strconv.FormatBool(v))
		default:
			return nil, fmt.Errorf("%w: %s must be true or false", errInvalidParams, k)
		}
	}
	for _, k := range l.ints {
		if args[k] == nil {
			continue
		}
		n, err := optionalInt(args, k)
		if err != nil {
			return nil, err
		}
		q.Set(k, strconv.Itoa(n))
	}
	return q, nil
}

// Row limits of the tools that list rows the server caps at 500: the result is
// cut to limit rows on this side, so it stays under maxResultBytes and the
// counts, which come first, are never the part that is cut.
const (
	defaultRowLimit = 50
	maxRowLimit     = 500
)

// rowLimit reads the optional limit argument of such a tool.
func rowLimit(args map[string]any) (int, error) {
	if args["limit"] == nil {
		return defaultRowLimit, nil
	}
	n, err := optionalInt(args, "limit")
	if err != nil {
		return 0, err
	}
	if n < 1 || n > maxRowLimit {
		return 0, fmt.Errorf("%w: limit must be between 1 and %d", errInvalidParams, maxRowLimit)
	}
	return n, nil
}
