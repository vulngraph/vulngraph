package cypher

import "math/big"

// Expr is any expression node. The concrete types are listed below; an
// executor switches on them.
type Expr interface {
	exprNode()
	Position() Pos
}

// NullLit is NULL.
type NullLit struct{ Pos Pos }

// BoolLit is TRUE or FALSE.
type BoolLit struct {
	Value bool
	Pos   Pos
}

// IntLit is an integer literal. A minus sign directly before an integer is
// folded in, so -9223372036854775808 is representable.
type IntLit struct {
	Value int64
	// Big is set, and Value zero, for a literal past INT64: the dialect's INT128.
	Big *big.Int
	Pos Pos
}

// FloatLit is a floating-point literal (1.5, .5, 1e-3).
type FloatLit struct {
	Value float64
	Pos   Pos
}

// StringLit is a string literal with its escapes decoded.
type StringLit struct {
	Value string
	Pos   Pos
}

// Parameter is $name or $1 (Name "1").
type Parameter struct {
	Name string
	Pos  Pos
}

// Variable is a bare name bound by a pattern, UNWIND, WITH or comprehension.
type Variable struct {
	Name string
	Pos  Pos
}

// PropertyAccess is Subject.Key. Key "*" is the dialect's n.* (every property).
type PropertyAccess struct {
	Subject Expr
	Key     string
	Pos     Pos
}

// ListLit is [a, b, …].
type ListLit struct {
	Items []Expr
	Pos   Pos
}

// MapLit is {key: value, …} (the dialect calls it a struct literal).
type MapLit struct {
	Entries []*MapEntry
	Pos     Pos
}

// UnaryOp is a prefix or postfix operator.
type UnaryOp int

const (
	OpNot       UnaryOp = iota // NOT x
	OpNegate                   // -x
	OpPlus                     // +x
	OpFactorial                // x! (postfix)
)

// Unary applies a UnaryOp to Operand.
type Unary struct {
	Op      UnaryOp
	Operand Expr
	Pos     Pos
}

// BinaryOp is an infix operator.
type BinaryOp int

const (
	OpOr BinaryOp = iota
	OpXor
	OpAnd
	OpEq  // =
	OpNeq // <>
	OpLt
	OpLe
	OpGt
	OpGe
	OpBitOr  // |
	OpBitAnd // &
	OpShiftL // <<
	OpShiftR // >>
	OpAdd
	OpSub
	OpMul
	OpDiv
	OpMod
	OpPow // ^
	OpIn
	OpStartsWith
	OpEndsWith
	OpContains
	OpRegexMatch // =~
)

// Binary applies a BinaryOp to Left and Right.
//
// Precedence follows the dialect, not openCypher, where they differ: IN, STARTS
// WITH, ENDS WITH, CONTAINS and =~ bind tighter than every arithmetic
// operator, and their right operand is an atom with property lookups. So
// a + b IN c is a + (b IN c), exactly as it ran on the graph engine.
type Binary struct {
	Op    BinaryOp
	Left  Expr
	Right Expr
	Pos   Pos
}

// IsNull is Operand IS NULL, or IS NOT NULL when Not is set.
type IsNull struct {
	Operand Expr
	Not     bool
	Pos     Pos
}

// Index is Subject[Index].
type Index struct {
	Subject Expr
	Index   Expr
	Pos     Pos
}

// Slice is Subject[From..To] (the dialect also accepts From:To). Either bound may be nil.
type Slice struct {
	Subject Expr
	From    Expr
	To      Expr
	Pos     Pos
}

// LabelCheck is Subject:Label or Subject:A|B — true when the node or rel has
// any one of Labels. The dialect has no such predicate (it writes label(n) = 'A');
// it is accepted for openCypher queries.
type LabelCheck struct {
	Subject Expr
	Labels  []string
	Pos     Pos
}

// FunctionCall is name(args), name(DISTINCT args), or count(*) (Star set,
// no Args). Name keeps the case it was written in; function names are
// case-insensitive. An argument may be a *Lambda or a *NamedArg.
type FunctionCall struct {
	Name     string
	Distinct bool
	Star     bool
	Args     []Expr
	Pos      Pos
}

// Lambda is a dialect list-function argument: x -> body or (x, y) -> body.
type Lambda struct {
	Params []string
	Body   Expr
	// Text is the lambda's source text as written, which the dialect names its
	// function call's column by.
	Text string
	Pos  Pos
}

// NamedArg is a dialect named function argument: name := value.
type NamedArg struct {
	Name  string
	Value Expr
	Pos   Pos
}

// Cast is CAST(Expr AS Type). Type is the data type as canonical text
// (INT64, STRING[], DECIMAL(10, 2), STRUCT(a INT64), …). The two-argument
// form CAST(x, 'INT64') is a *FunctionCall named CAST.
type Cast struct {
	Expr Expr
	Type string
	Pos  Pos
}

// Case is CASE [Subject] WHEN … THEN … [ELSE …] END. Subject is nil for the
// searched form, where each When is a predicate.
type Case struct {
	Subject Expr
	Whens   []*CaseWhen
	Else    Expr // nil when absent
	Pos     Pos
}

// CaseWhen is one WHEN … THEN … arm.
type CaseWhen struct {
	When Expr
	Then Expr
}

// QuantifierKind is the quantifier of a *Quantifier.
type QuantifierKind int

const (
	QuantAll QuantifierKind = iota
	QuantAny
	QuantNone
	QuantSingle
)

// Quantifier is ALL / ANY / NONE / SINGLE (Variable IN List WHERE Where).
type Quantifier struct {
	Kind     QuantifierKind
	Variable string
	List     Expr
	Where    Expr
	// WhereText is Where's source text, which the dialect names the column by.
	WhereText string
	Pos       Pos
}

// ListComprehension is [Variable IN List WHERE Where | Map]. Where or Map
// may be nil, but not both: [x IN list] with neither is a one-element list
// literal holding x IN list, as in the dialect.
type ListComprehension struct {
	Variable string
	List     Expr
	Where    Expr
	Map      Expr
	Pos      Pos
}

// PatternExpr is a pattern used as a predicate: (a)-[:R]->(b) in WHERE is
// true when at least one match exists. It always has at least one rel.
type PatternExpr struct {
	Element *PatternElement
	Pos     Pos
}

// PatternComprehension is [p = pattern WHERE Where | Map]: one Map value per
// match. Variable and Where are optional.
type PatternComprehension struct {
	Variable string
	Element  *PatternElement
	Where    Expr
	Map      Expr
	Pos      Pos
}

// SubqueryKind is EXISTS or COUNT.
type SubqueryKind int

const (
	SubqueryExists SubqueryKind = iota
	SubqueryCount
)

// Subquery is EXISTS { MATCH pattern WHERE … } or COUNT { … }.
type Subquery struct {
	Kind    SubqueryKind
	Pattern []*PatternPart
	Where   Expr      // nil when absent
	Hint    *JoinNode // nil when absent
	Pos     Pos
}

func (*NullLit) exprNode()              {}
func (*BoolLit) exprNode()              {}
func (*IntLit) exprNode()               {}
func (*FloatLit) exprNode()             {}
func (*StringLit) exprNode()            {}
func (*Parameter) exprNode()            {}
func (*Variable) exprNode()             {}
func (*PropertyAccess) exprNode()       {}
func (*ListLit) exprNode()              {}
func (*MapLit) exprNode()               {}
func (*Unary) exprNode()                {}
func (*Binary) exprNode()               {}
func (*IsNull) exprNode()               {}
func (*Index) exprNode()                {}
func (*Slice) exprNode()                {}
func (*LabelCheck) exprNode()           {}
func (*FunctionCall) exprNode()         {}
func (*Lambda) exprNode()               {}
func (*NamedArg) exprNode()             {}
func (*Cast) exprNode()                 {}
func (*Case) exprNode()                 {}
func (*Quantifier) exprNode()           {}
func (*ListComprehension) exprNode()    {}
func (*PatternExpr) exprNode()          {}
func (*PatternComprehension) exprNode() {}
func (*Subquery) exprNode()             {}

func (e *NullLit) Position() Pos              { return e.Pos }
func (e *BoolLit) Position() Pos              { return e.Pos }
func (e *IntLit) Position() Pos               { return e.Pos }
func (e *FloatLit) Position() Pos             { return e.Pos }
func (e *StringLit) Position() Pos            { return e.Pos }
func (e *Parameter) Position() Pos            { return e.Pos }
func (e *Variable) Position() Pos             { return e.Pos }
func (e *PropertyAccess) Position() Pos       { return e.Pos }
func (e *ListLit) Position() Pos              { return e.Pos }
func (e *MapLit) Position() Pos               { return e.Pos }
func (e *Unary) Position() Pos                { return e.Pos }
func (e *Binary) Position() Pos               { return e.Pos }
func (e *IsNull) Position() Pos               { return e.Pos }
func (e *Index) Position() Pos                { return e.Pos }
func (e *Slice) Position() Pos                { return e.Pos }
func (e *LabelCheck) Position() Pos           { return e.Pos }
func (e *FunctionCall) Position() Pos         { return e.Pos }
func (e *Lambda) Position() Pos               { return e.Pos }
func (e *NamedArg) Position() Pos             { return e.Pos }
func (e *Cast) Position() Pos                 { return e.Pos }
func (e *Case) Position() Pos                 { return e.Pos }
func (e *Quantifier) Position() Pos           { return e.Pos }
func (e *ListComprehension) Position() Pos    { return e.Pos }
func (e *PatternExpr) Position() Pos          { return e.Pos }
func (e *PatternComprehension) Position() Pos { return e.Pos }
func (e *Subquery) Position() Pos             { return e.Pos }
