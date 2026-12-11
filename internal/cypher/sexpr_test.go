package cypher

import (
	"fmt"
	"strings"
)

// sx renders an expression as a fully parenthesized s-expression, so tests
// can pin the tree shape (precedence, folding) without the printer.
func sx(e Expr) string {
	switch e := e.(type) {
	case nil:
		return "_"
	case *NullLit:
		return "null"
	case *BoolLit:
		return fmt.Sprint(e.Value)
	case *IntLit:
		return fmt.Sprint(e.Value)
	case *FloatLit:
		return fmt.Sprintf("%gf", e.Value)
	case *StringLit:
		return fmt.Sprintf("%q", e.Value)
	case *Parameter:
		return "$" + e.Name
	case *Variable:
		return e.Name
	case *PropertyAccess:
		return "(. " + sx(e.Subject) + " " + e.Key + ")"
	case *LabelCheck:
		return "(: " + sx(e.Subject) + " " + strings.Join(e.Labels, "|") + ")"
	case *ListLit:
		return "[" + sxList(e.Items) + "]"
	case *MapLit:
		parts := make([]string, len(e.Entries))
		for i, m := range e.Entries {
			parts[i] = m.Key + ":" + sx(m.Value)
		}
		return "{" + strings.Join(parts, " ") + "}"
	case *Unary:
		return "(" + []string{"NOT", "neg", "pos", "!"}[e.Op] + " " + sx(e.Operand) + ")"
	case *Binary:
		return "(" + sxOps[e.Op] + " " + sx(e.Left) + " " + sx(e.Right) + ")"
	case *IsNull:
		if e.Not {
			return "(notnull " + sx(e.Operand) + ")"
		}
		return "(isnull " + sx(e.Operand) + ")"
	case *Index:
		return "(idx " + sx(e.Subject) + " " + sx(e.Index) + ")"
	case *Slice:
		return "(slice " + sx(e.Subject) + " " + sx(e.From) + " " + sx(e.To) + ")"
	case *FunctionCall:
		s := "(call " + e.Name
		if e.Distinct {
			s += " distinct"
		}
		if e.Star {
			s += " *"
		}
		if len(e.Args) > 0 {
			s += " " + sxList(e.Args)
		}
		return s + ")"
	case *Lambda:
		return "(lambda " + strings.Join(e.Params, ",") + " " + sx(e.Body) + ")"
	case *NamedArg:
		return "(:= " + e.Name + " " + sx(e.Value) + ")"
	case *Cast:
		return "(cast " + sx(e.Expr) + " " + e.Type + ")"
	case *Case:
		s := "(case " + sx(e.Subject)
		for _, w := range e.Whens {
			s += " " + sx(w.When) + "->" + sx(w.Then)
		}
		return s + " else " + sx(e.Else) + ")"
	case *Quantifier:
		return fmt.Sprintf("(quant%d %s %s %s)", e.Kind, e.Variable, sx(e.List), sx(e.Where))
	case *ListComprehension:
		return "(listcomp " + e.Variable + " " + sx(e.List) + " " + sx(e.Where) + " " + sx(e.Map) + ")"
	case *PatternExpr:
		return fmt.Sprintf("(pattern %d)", len(e.Element.Rels))
	case *PatternComprehension:
		return fmt.Sprintf("(patcomp %s %d %s %s)", e.Variable, len(e.Element.Rels), sx(e.Where), sx(e.Map))
	case *Subquery:
		return fmt.Sprintf("(subquery%d %d %s)", e.Kind, len(e.Pattern), sx(e.Where))
	}
	return fmt.Sprintf("?%T", e)
}

func sxList(es []Expr) string {
	parts := make([]string, len(es))
	for i, e := range es {
		parts[i] = sx(e)
	}
	return strings.Join(parts, " ")
}

var sxOps = []string{"OR", "XOR", "AND", "=", "<>", "<", "<=", ">", ">=", "|", "&", "<<", ">>",
	"+", "-", "*", "/", "%", "^", "IN", "STARTS", "ENDS", "CONTAINS", "=~"}
