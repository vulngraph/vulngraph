// Package cypher parses Vulngraph Cypher: the read part of openCypher as the
// dialect EngineDB grammar accepts it, so every saved query and agent
// query that ran on the graph engine parses unchanged.
//
// Parse turns a query into an AST (ast.go, ast_expr.go); String renders an AST
// back as canonical Cypher. The package is read-only by construction: the
// grammar has no write, DDL, IO, procedure or transaction clause, and every
// such keyword is refused with CodeNotReadOnly before parsing starts.
//
// Layout: lexer.go and token.go tokenize, parser.go parses clauses,
// parser_pattern.go patterns, parser_expr.go expressions, print.go prints.
package cypher
