package graphnative

// reject.go — constructs the graph engine refuses on this schema, refused with its
// messages so a query fails the same way on both engines.

import (
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// rejectWeight refuses * WSHORTEST(prop) and * ALL WSHORTEST(prop). the graph engine
// weighs paths only by a numeric rel property, and every rel property in the
// schema is a STRING (measured: "STRING weight type is not supported", and
// an unknown property named for an empty variable).
func (b *binder) rejectWeight(rp *cypher.RelPattern, prop string) {
	k := tAny
	for _, t := range b.relTables(rp.Types) {
		rt := &b.cat.rels[t]
		if c, ok := rt.colIx[prop]; ok {
			k = colType(rt.cols[c].Type)
			break
		}
	}
	if k == tAny {
		fail(ClassRejected, "Binder exception: Cannot find property %s for .", prop)
	}
	fail(ClassRejected, "Binder exception: %s weight type is not supported for weighted shortest path.", k)
}

// rejectPathFunction refuses openCypher's shortestPath(…) and
// allShortestPaths(…): the graph engine's grammar has neither, and its parser stops
// at the function name, or at the '(' after it when the path is unbound
// (measured).
func (b *binder) rejectPathFunction(pp *cypher.PatternPart) {
	start := pp.Pos.Offset
	if pp.Variable != "" {
		start += strings.Index(b.src[start:], "=") + 1
	}
	for start < len(b.src) && isSpace(b.src[start]) {
		start++
	}
	end := start
	for end < len(b.src) && b.src[end] != '(' && !isSpace(b.src[end]) {
		end++
	}
	if pp.Variable == "" {
		start, end = end, end+1
	}
	fail(ClassRejected, "%s", engineParserError(b.src, start, end))
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// engineParserError renders an ANTLR "Invalid input" error the way the graph engine
// does: the query up to the offending token, its line and column, then the
// line itself with the token underlined.
func engineParserError(src string, start, end int) string {
	lineStart := strings.LastIndexByte(src[:start], '\n') + 1
	lineEnd := strings.IndexByte(src[start:], '\n')
	if lineEnd < 0 {
		lineEnd = len(src)
	} else {
		lineEnd += start
	}
	line := strings.Count(src[:start], "\n") + 1
	col := start - lineStart
	return "Parser exception: Invalid input <" + src[:end] + ">: expected rule oC_SingleQuery (line: " +
		strconv.Itoa(line) + ", offset: " + strconv.Itoa(col) + ")\n\"" + src[lineStart:lineEnd] + "\"\n" +
		strings.Repeat(" ", col+1) + strings.Repeat("^", end-start)
}
