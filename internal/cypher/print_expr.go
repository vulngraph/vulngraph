package cypher

import (
	"strconv"
	"strings"
)

// Printing precedence, mirroring the parser's levels (parser_expr.go).
const (
	precOr = iota + 1
	precXor
	precAnd
	precNot
	precCompare
	precBitOr
	precBitAnd
	precShift
	precAdd
	precMul
	precPow
	precPostfix // IN, string operators, [i], [a..b], IS NULL
	precUnary   // - +, and negative literals
	precFactorial
	precLookup // .key, :Label
	precAtom
)

var binaryText = map[BinaryOp]string{
	OpOr: "OR", OpXor: "XOR", OpAnd: "AND", OpEq: "=", OpNeq: "<>", OpLt: "<", OpLe: "<=",
	OpGt: ">", OpGe: ">=", OpBitOr: "|", OpBitAnd: "&", OpShiftL: "<<", OpShiftR: ">>",
	OpAdd: "+", OpSub: "-", OpMul: "*", OpDiv: "/", OpMod: "%", OpPow: "^", OpIn: "IN",
	OpStartsWith: "STARTS WITH", OpEndsWith: "ENDS WITH", OpContains: "CONTAINS", OpRegexMatch: "=~",
}

var binaryPrec = map[BinaryOp]int{
	OpOr: precOr, OpXor: precXor, OpAnd: precAnd,
	OpEq: precCompare, OpNeq: precCompare, OpLt: precCompare, OpLe: precCompare, OpGt: precCompare, OpGe: precCompare,
	OpBitOr: precBitOr, OpBitAnd: precBitAnd, OpShiftL: precShift, OpShiftR: precShift,
	OpAdd: precAdd, OpSub: precAdd, OpMul: precMul, OpDiv: precMul, OpMod: precMul, OpPow: precPow,
	OpIn: precPostfix, OpStartsWith: precPostfix, OpEndsWith: precPostfix, OpContains: precPostfix, OpRegexMatch: precPostfix,
}

func precOf(e Expr) int {
	switch e := e.(type) {
	case *Binary:
		return binaryPrec[e.Op]
	case *Unary:
		switch e.Op {
		case OpNot:
			return precNot
		case OpFactorial:
			return precFactorial
		}
		return precUnary
	case *IsNull, *Index, *Slice:
		return precPostfix
	case *PropertyAccess, *LabelCheck:
		return precLookup
	case *IntLit, *FloatLit:
		if isNegativeNumber(e) {
			return precUnary
		}
	case *Lambda, *NamedArg:
		return 0
	}
	return precAtom
}

// needsParens reports whether e must be parenthesized where an operand of
// at least precedence min is expected. Parentheses never change the AST, so
// erring towards them is always safe.
func (pr *printer) needsParens(e Expr, min int) bool {
	if precOf(e) < min {
		return true
	}
	switch e := e.(type) {
	case *Binary:
		return e.Op == OpBitOr && pr.ctx.noPipe
	case *LabelCheck:
		return pr.ctx.noLabel || (pr.ctx.noPipe && len(e.Labels) > 1)
	}
	return false
}

func (pr *printer) expr(e Expr, min int) {
	if pr.needsParens(e, min) {
		pr.w("(")
		pr.withCtx(exprContext{}, func() { pr.bare(e) })
		pr.w(")")
		return
	}
	pr.bare(e)
}

// grouped prints f inside a bracketing construct, which resets the context.
func (pr *printer) grouped(f func()) { pr.withCtx(exprContext{}, f) }

func (pr *printer) bare(e Expr) {
	switch e := e.(type) {
	case *NullLit:
		pr.w("NULL")
	case *BoolLit:
		pr.w(strings.ToUpper(strconv.FormatBool(e.Value)))
	case *IntLit:
		if e.Big != nil {
			pr.w(e.Big.String())
		} else {
			pr.w(strconv.FormatInt(e.Value, 10))
		}
	case *FloatLit:
		pr.w(formatFloat(e.Value))
	case *StringLit:
		pr.w(quoteString(e.Value))
	case *Parameter:
		pr.w(formatParam(e.Name))
	case *Variable:
		pr.w(quoteName(e.Name))
	case *PropertyAccess:
		pr.propertyAccess(e)
	case *LabelCheck:
		if _, chained := e.Subject.(*LabelCheck); chained {
			pr.w("(")
			pr.grouped(func() { pr.bare(e.Subject) })
			pr.w(")")
		} else {
			pr.expr(e.Subject, precLookup)
		}
		pr.labels(e.Labels)
	case *ListLit:
		pr.w("[")
		pr.withCtx(exprContext{noPipe: true}, func() { pr.exprList(e.Items) })
		pr.w("]")
	case *MapLit:
		pr.mapLit(e)
	case *Unary:
		pr.unary(e)
	case *Binary:
		pr.binary(e)
	case *IsNull:
		pr.expr(e.Operand, precPostfix)
		if e.Not {
			pr.w(" IS NOT NULL")
		} else {
			pr.w(" IS NULL")
		}
	case *Index:
		pr.expr(e.Subject, precPostfix)
		pr.w("[")
		pr.withCtx(exprContext{noLabel: true}, func() { pr.expr(e.Index, 0) })
		pr.w("]")
	case *Slice:
		pr.expr(e.Subject, precPostfix)
		pr.w("[")
		pr.withCtx(exprContext{noLabel: true}, func() {
			if e.From != nil {
				pr.expr(e.From, 0)
			}
			pr.w("..")
			if e.To != nil {
				pr.expr(e.To, 0)
			}
		})
		pr.w("]")
	default:
		pr.compound(e)
	}
}

func (pr *printer) propertyAccess(e *PropertyAccess) {
	switch e.Subject.(type) {
	case *Index, *Slice:
		pr.expr(e.Subject, precPostfix)
	default:
		pr.expr(e.Subject, precLookup)
	}
	if e.Key == "*" {
		pr.w(".*")
		return
	}
	pr.w("." + quoteName(e.Key))
}

func (pr *printer) unary(e *Unary) {
	switch e.Op {
	case OpNot:
		pr.w("NOT ")
		pr.expr(e.Operand, precNot)
	case OpFactorial:
		pr.expr(e.Operand, precLookup)
		pr.w("!")
	default:
		if e.Op == OpNegate {
			pr.w("-")
		} else {
			pr.w("+")
		}
		// A number right after a minus would fold into a negative literal.
		if isNumber(e.Operand) {
			pr.w("(")
			pr.grouped(func() { pr.bare(e.Operand) })
			pr.w(")")
			return
		}
		pr.expr(e.Operand, precUnary)
	}
}

func (pr *printer) binary(e *Binary) {
	prec := binaryPrec[e.Op]
	left, right := prec, prec+1
	switch prec {
	case precCompare:
		left, right = precBitOr, precBitOr
	case precPostfix:
		left, right = precPostfix, precLookup
	}
	pr.expr(e.Left, left)
	pr.w(" " + binaryText[e.Op] + " ")
	// A signed right operand is parenthesized so the output never reads as a
	// relationship arrow after a parenthesized left operand: (a) - (-b).
	if u, ok := e.Right.(*Unary); (ok && (u.Op == OpNegate || u.Op == OpPlus)) || isNegativeNumber(e.Right) {
		pr.w("(")
		pr.grouped(func() { pr.bare(e.Right) })
		pr.w(")")
		return
	}
	pr.expr(e.Right, right)
}

func (pr *printer) exprList(items []Expr) {
	for i, it := range items {
		if i > 0 {
			pr.w(", ")
		}
		pr.expr(it, 0)
	}
}

func (pr *printer) mapLit(m *MapLit) {
	pr.w("{")
	pr.grouped(func() {
		for i, e := range m.Entries {
			if i > 0 {
				pr.w(", ")
			}
			if e.Key == "" {
				pr.w("''")
			} else {
				pr.w(quoteName(e.Key))
			}
			pr.w(": ")
			pr.expr(e.Value, 0)
		}
	})
	pr.w("}")
}

// compound prints the bracketed and keyword-delimited expressions.
func (pr *printer) compound(e Expr) {
	switch e := e.(type) {
	case *FunctionCall:
		pr.functionCall(e)
	case *Lambda:
		if len(e.Params) == 1 {
			pr.w(quoteName(e.Params[0]))
		} else {
			pr.w("(")
			for i, p := range e.Params {
				if i > 0 {
					pr.w(", ")
				}
				pr.w(quoteName(p))
			}
			pr.w(")")
		}
		pr.w(" -> ")
		pr.expr(e.Body, 0)
	case *NamedArg:
		pr.w(quoteName(e.Name) + " := ")
		pr.expr(e.Value, 0)
	case *Cast:
		pr.w("CAST(")
		pr.grouped(func() { pr.expr(e.Expr, 0) })
		pr.w(" AS " + e.Type + ")")
	case *Case:
		pr.caseExpr(e)
	case *Quantifier:
		pr.w([]string{"ALL", "ANY", "NONE", "SINGLE"}[e.Kind] + "(" + quoteName(e.Variable) + " IN ")
		pr.grouped(func() {
			pr.expr(e.List, 0)
			pr.w(" WHERE ")
			pr.expr(e.Where, 0)
		})
		pr.w(")")
	case *ListComprehension:
		pr.w("[" + quoteName(e.Variable) + " IN ")
		pr.withCtx(exprContext{noPipe: true}, func() {
			pr.expr(e.List, 0)
			if e.Where != nil {
				pr.w(" WHERE ")
				pr.expr(e.Where, 0)
			}
		})
		if e.Map != nil {
			pr.w(" | ")
			pr.grouped(func() { pr.expr(e.Map, 0) })
		}
		pr.w("]")
	case *PatternExpr:
		pr.element(e.Element)
	case *PatternComprehension:
		pr.w("[")
		if e.Variable != "" {
			pr.w(quoteName(e.Variable) + " = ")
		}
		pr.element(e.Element)
		if e.Where != nil {
			pr.w(" WHERE ")
			pr.withCtx(exprContext{noPipe: true}, func() { pr.expr(e.Where, 0) })
		}
		pr.w(" | ")
		pr.grouped(func() { pr.expr(e.Map, 0) })
		pr.w("]")
	case *Subquery:
		if e.Kind == SubqueryCount {
			pr.w("COUNT { MATCH ")
		} else {
			pr.w("EXISTS { MATCH ")
		}
		pr.grouped(func() {
			pr.patternParts(e.Pattern)
			pr.where(e.Where)
			pr.hint(e.Hint)
		})
		pr.w(" }")
	}
}

func (pr *printer) functionCall(f *FunctionCall) {
	name := f.Name
	// CAST( always parses as the CAST form, which needs exactly two arguments.
	castForm := strings.EqualFold(name, "cast") && len(f.Args) == 2 && !f.Distinct && !f.Star
	up := strings.ToUpper(name)
	if !castForm && (!isPlainIdent(name) || reservedWords[up] || forbiddenWords[up] || up == "CAST") {
		name = "`" + strings.ReplaceAll(name, "`", "``") + "`"
	}
	pr.w(name + "(")
	pr.grouped(func() {
		if f.Star {
			pr.w("*")
			return
		}
		if f.Distinct {
			pr.w("DISTINCT ")
		}
		pr.exprList(f.Args)
	})
	pr.w(")")
}

func (pr *printer) caseExpr(c *Case) {
	pr.w("CASE")
	pr.grouped(func() {
		if c.Subject != nil {
			pr.w(" ")
			pr.expr(c.Subject, 0)
		}
		for _, w := range c.Whens {
			pr.w(" WHEN ")
			pr.expr(w.When, 0)
			pr.w(" THEN ")
			pr.expr(w.Then, 0)
		}
		if c.Else != nil {
			pr.w(" ELSE ")
			pr.expr(c.Else, 0)
		}
	})
	pr.w(" END")
}
