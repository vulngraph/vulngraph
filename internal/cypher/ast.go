package cypher

// Query is a whole statement: one single query, optionally followed by
// UNION / UNION ALL and further single queries.
type Query struct {
	Head   *SingleQuery
	Unions []*Union
}

// Union joins one more single query onto a Query.
type Union struct {
	All   bool // UNION ALL keeps duplicates; plain UNION removes them
	Query *SingleQuery
	Pos   Pos
}

// SingleQuery is a sequence of clauses run in order. Parse guarantees that
// the last clause is a *Return and no other clause is.
type SingleQuery struct {
	Clauses []Clause
}

// Clause is one of *Match, *Unwind, *With, *Return.
type Clause interface {
	clauseNode()
	Position() Pos
}

// Match is MATCH or OPTIONAL MATCH.
type Match struct {
	Optional bool
	Pattern  []*PatternPart // comma-separated parts, matched together
	Where    Expr           // nil when absent
	Hint     *JoinNode      // The dialect planner hint (HINT …); nil when absent
	Pos      Pos
}

// Unwind is UNWIND Expr AS Variable.
type Unwind struct {
	Expr     Expr
	Variable string
	Pos      Pos
}

// With is WITH: a projection that starts a new query part, then an optional
// WHERE over the projected names.
type With struct {
	Projection *Projection
	Where      Expr // nil when absent
	Pos        Pos
}

// Return is RETURN, the last clause of every single query.
type Return struct {
	Projection *Projection
	Pos        Pos
}

func (*Match) clauseNode()  {}
func (*Unwind) clauseNode() {}
func (*With) clauseNode()   {}
func (*Return) clauseNode() {}

func (c *Match) Position() Pos  { return c.Pos }
func (c *Unwind) Position() Pos { return c.Pos }
func (c *With) Position() Pos   { return c.Pos }
func (c *Return) Position() Pos { return c.Pos }

// Projection is the body shared by WITH and RETURN.
type Projection struct {
	Distinct bool
	Items    *ProjectionItems
	OrderBy  []*SortItem // nil when absent
	Skip     Expr        // nil when absent
	Limit    Expr        // nil when absent
}

// ProjectionItems is `*`, a list of items, or `*` followed by items.
type ProjectionItems struct {
	Star  bool
	Items []*ProjectionItem
}

// ProjectionItem is one projected expression. Alias is "" when the item has
// no AS. Text is the expression's source text as written, which the dialect uses as
// the column name of an unaliased item; it records spelling, not meaning, so
// printing and re-parsing may change its spacing.
type ProjectionItem struct {
	Expr  Expr
	Alias string
	Text  string
	Pos   Pos
}

// SortItem is one ORDER BY key. ASC/ASCENDING and DESC/DESCENDING normalize
// to Desc.
type SortItem struct {
	Expr Expr
	Desc bool
}

// PatternPart is one comma-separated part of a pattern, optionally bound to
// a path variable (p = …) and optionally wrapped in shortestPath(…) or
// allShortestPaths(…).
type PatternPart struct {
	Variable string // "" when the path is not bound
	Shortest PathFunction
	Element  *PatternElement
	Pos      Pos
}

// PathFunction is the openCypher path function a pattern part is wrapped in.
type PathFunction int

const (
	PathPlain            PathFunction = iota
	PathShortest                      // shortestPath(…)
	PathAllShortestPaths              // allShortestPaths(…)
)

// PatternElement is a chain: Nodes[0] Rels[0] Nodes[1] … Rels[n-1] Nodes[n].
// len(Nodes) == len(Rels)+1 always. Parentheses around an element, legal in
// the grammar, are not recorded: they do not change its meaning.
type PatternElement struct {
	Nodes []*NodePattern
	Rels  []*RelPattern
}

// NodePattern is (variable:Label|Label2 {key: expr}). Every part is optional.
// A node matches when it has any one of Labels: the dialect reads both :A:B and
// :A|B as alternatives, because a node has exactly one label.
type NodePattern struct {
	Variable   string
	Labels     []string
	Properties []*MapEntry // nil when absent; empty for {}
	Pos        Pos
}

// Direction is a relationship pattern's direction, read left to right.
type Direction int

const (
	DirectionOut  Direction = iota // -[]->
	DirectionIn                    // <-[]-
	DirectionBoth                  // -[]- (either direction)
)

// RelPattern is -[variable:TYPE|TYPE2 *range {key: expr}]->. A relationship
// matches when it has any one of Types; no Types matches every type.
// Recursive is nil for a single hop.
type RelPattern struct {
	Variable   string
	Types      []string
	Direction  Direction
	Recursive  *Recursive
	Properties []*MapEntry // nil when absent; empty for {}
	Pos        Pos
}

// Recursive is the variable-length part of a relationship pattern:
// * [SHORTEST | ALL SHORTEST | WSHORTEST(p) | ALL WSHORTEST(p) | TRAIL | ACYCLIC]
// [min..max] [(r, n | WHERE … | {…}, {…})].
type Recursive struct {
	Kind RecursiveKind
	// WeightProperty is the rel property WSHORTEST / ALL WSHORTEST weighs by.
	WeightProperty string
	// Min and Max are the hop bounds; nil means the bound was left out and
	// the engine default applies. *n parses as Min = Max = n.
	Min    *int64
	Max    *int64
	Filter *RecursiveFilter // nil when absent
}

// RecursiveKind is the path semantics of a variable-length relationship.
type RecursiveKind int

const (
	RecursiveWalk         RecursiveKind = iota // plain *
	RecursiveShortest                          // * SHORTEST
	RecursiveAllShortest                       // * ALL SHORTEST
	RecursiveWShortest                         // * WSHORTEST(prop)
	RecursiveAllWShortest                      // * ALL WSHORTEST(prop)
	RecursiveTrail                             // * TRAIL
	RecursiveAcyclic                           // * ACYCLIC
)

// RecursiveFilter is the dialect's recursive comprehension: (r, n | WHERE pred |
// {rel items}, {node items}). RelVariable and NodeVariable name each
// intermediate rel and node; Where filters them; the projections, when
// present, choose which of their properties the path keeps.
type RecursiveFilter struct {
	RelVariable    string
	NodeVariable   string
	Where          Expr             // nil when absent
	RelProjection  *ProjectionItems // nil when absent
	NodeProjection *ProjectionItems // nil when absent
}

// MapEntry is one key: value pair of a pattern's properties or a map literal.
type MapEntry struct {
	Key   string
	Value Expr
	Pos   Pos
}

// JoinNode is a dialect join hint: a table name, a binary JOIN, or a base
// followed by MULTI_JOIN names. Exactly one form is set.
type JoinNode struct {
	Name       string
	JoinLeft   *JoinNode
	JoinRight  *JoinNode
	MultiBase  *JoinNode
	MultiNames []string
}
