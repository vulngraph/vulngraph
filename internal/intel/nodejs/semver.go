package nodejs

import (
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"
)

type versionRange struct {
	lower, upper                   string
	lowerExclusive, upperInclusive bool
}

func (r versionRange) contains(v string) bool {
	if r.lower != "" {
		c := semver.Compare(v, r.lower)
		if c < 0 || c == 0 && r.lowerExclusive {
			return false
		}
	}
	if r.upper != "" {
		c := semver.Compare(v, r.upper)
		if c > 0 || c == 0 && !r.upperInclusive {
			return false
		}
	}
	return true
}

func parseExpression(expr string) ([][]versionRange, error) {
	var result [][]versionRange
	for _, clause := range strings.Split(expr, "||") {
		words := strings.Fields(clause)
		if len(words) == 0 {
			return nil, fmt.Errorf("empty version clause")
		}
		var ranges []versionRange
		for i := 0; i < len(words); i++ {
			token := words[i]
			if token == ">=" || token == "<=" || token == ">" || token == "<" || token == "=" || token == "^" || token == "~" {
				i++
				if i == len(words) {
					return nil, fmt.Errorf("missing version after %s", token)
				}
				token += words[i]
			}
			r, err := parseConstraint(token)
			if err != nil {
				return nil, err
			}
			ranges = append(ranges, r)
		}
		result = append(result, ranges)
	}
	return result, nil
}

func parseConstraint(token string) (versionRange, error) {
	op := ""
	for _, prefix := range []string{">=", "<=", ">", "<", "=", "^", "~"} {
		if strings.HasPrefix(token, prefix) {
			op = prefix
			token = strings.TrimPrefix(token, prefix)
			break
		}
	}
	token = strings.TrimPrefix(token, "v")
	if token == "*" || token == "x" || token == "X" {
		return versionRange{}, nil
	}
	parts := strings.Split(token, ".")
	if len(parts) > 3 || len(parts) == 0 {
		return versionRange{}, fmt.Errorf("invalid version %q", token)
	}
	numbers := [3]int{}
	precision := 0
	wildcard := false
	for i, part := range parts {
		if part == "x" || part == "X" || part == "*" {
			wildcard = true
			continue
		}
		if wildcard {
			return versionRange{}, fmt.Errorf("invalid version %q", token)
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 100000000 {
			return versionRange{}, fmt.Errorf("invalid version %q", token)
		}
		numbers[i] = n
		precision++
	}
	if precision == 0 {
		return versionRange{}, fmt.Errorf("invalid version %q", token)
	}
	version := func(n [3]int) string { return fmt.Sprintf("v%d.%d.%d", n[0], n[1], n[2]) }
	lo := version(numbers)
	ceil := numbers
	if precision == 1 {
		ceil[0]++
		ceil[1], ceil[2] = 0, 0
	} else {
		ceil[1]++
		ceil[2] = 0
	}
	next := version(ceil)
	switch op {
	case "", "=":
		if precision == 3 {
			return versionRange{lower: lo, upper: lo, upperInclusive: true}, nil
		}
		return versionRange{lower: lo, upper: next}, nil
	case ">=":
		return versionRange{lower: lo}, nil
	case ">":
		if precision < 3 {
			return versionRange{lower: next}, nil
		}
		return versionRange{lower: lo, lowerExclusive: true}, nil
	case "<":
		return versionRange{upper: lo}, nil
	case "<=":
		if precision < 3 {
			return versionRange{upper: next}, nil
		}
		return versionRange{upper: lo, upperInclusive: true}, nil
	case "~":
		return versionRange{lower: lo, upper: next}, nil
	case "^":
		upper := numbers
		switch {
		case numbers[0] > 0 || precision == 1:
			upper[0]++
			upper[1], upper[2] = 0, 0
		case numbers[1] > 0 || precision == 2:
			upper[1]++
			upper[2] = 0
		default:
			upper[2]++
		}
		return versionRange{lower: lo, upper: version(upper)}, nil
	}
	return versionRange{}, fmt.Errorf("unsupported constraint %q", token)
}

func matches(expr [][]versionRange, v string) bool {
	for _, clause := range expr {
		ok := true
		for _, r := range clause {
			if !r.contains(v) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
