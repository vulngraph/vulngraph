package cypher

import "strings"

// tokenKind classifies a token. Keywords are not their own kind: a bare word
// is tokWord, and the parser decides from context whether it is a keyword,
// because most Kùzu keywords (MATCH, COUNT, LIMIT, TYPE, …) are also valid
// names.
type tokenKind int

const (
	tokEOF tokenKind = iota
	tokWord          // bare identifier or keyword
	tokQuoted        // backtick-quoted name; never a keyword
	tokString
	tokInt
	tokFloat
	tokParam // $name or $1; text is the name
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokLBrace
	tokRBrace
	tokComma
	tokDot
	tokDotDot
	tokColon
	tokSemicolon
	tokPipe
	tokAmp
	tokPlus
	tokMinus
	tokStar
	tokSlash
	tokPercent
	tokCaret
	tokEq
	tokNeq // <>
	tokLt
	tokLe
	tokGt
	tokGe
	tokRegex  // =~
	tokShiftL // <<
	tokShiftR // >>
	tokBang   // ! (factorial)
	tokBangEq // != (not valid Cypher; kept so the error can say so)
)

var punctNames = map[tokenKind]string{
	tokEOF: "end of input", tokLParen: "'('", tokRParen: "')'", tokLBracket: "'['",
	tokRBracket: "']'", tokLBrace: "'{'", tokRBrace: "'}'", tokComma: "','", tokDot: "'.'",
	tokDotDot: "'..'", tokColon: "':'", tokSemicolon: "';'", tokPipe: "'|'", tokAmp: "'&'",
	tokPlus: "'+'", tokMinus: "'-'", tokStar: "'*'", tokSlash: "'/'", tokPercent: "'%'",
	tokCaret: "'^'", tokEq: "'='", tokNeq: "'<>'", tokLt: "'<'", tokLe: "'<='", tokGt: "'>'",
	tokGe: "'>='", tokRegex: "'=~'", tokShiftL: "'<<'", tokShiftR: "'>>'", tokBang: "'!'",
	tokBangEq: "'!='",
}

type token struct {
	kind tokenKind
	text string // decoded value for strings and quoted names; source text otherwise
	pos  Pos
	end  int // byte offset just past the token
}

// upper returns the keyword spelling of a bare word, or "" for any other token.
func (t token) upper() string {
	if t.kind != tokWord {
		return ""
	}
	return strings.ToUpper(t.text)
}

func (t token) describe() string {
	switch t.kind {
	case tokWord:
		return "'" + t.text + "'"
	case tokQuoted:
		return "name `" + t.text + "`"
	case tokString:
		return "string literal"
	case tokInt, tokFloat:
		return "number " + t.text
	case tokParam:
		return "parameter $" + t.text
	}
	return punctNames[t.kind]
}

// forbiddenWords are refused anywhere a bare word appears, whatever the
// grammar position: graphquery.IsReadOnly's denylist, kept word for word.
// Most are legal names in the Kùzu grammar, but refusing them outright keeps
// read-only enforcement independent of how any clause is parsed — a write
// cannot slip through as an unexpected parse. Backtick-quote a name that
// collides (n.`set`).
var forbiddenWords = wordSet("CREATE MERGE SET DELETE REMOVE DROP COPY ALTER LOAD INSTALL " +
	"ATTACH DETACH EXPORT IMPORT USE CALL MACRO CHECKPOINT BEGIN COMMIT ROLLBACK")

// statementWords start a statement or clause that is not a read query. At a
// clause position they are refused as not_read_only; elsewhere they are
// ordinary names (n.update is a property).
var statementWords = wordSet("FOREACH EXPLAIN PROFILE ANALYZE COMMENT UNINSTALL UPDATE FORCE " +
	"YIELD")

// reservedWords are the Kùzu keywords that are not in its
// iC_NonReservedKeywords rule (LadybugDB src/antlr4/keywords.txt minus
// Cypher.g4's non-reserved list, at the tag scripts/fetch-ladybug.sh pins).
// None may be a bare variable, label, property or function name; GROUP is the
// one the schema meets, so labels write it `Group`.
var reservedWords = wordSet("ACYCLIC ANY ALL AND ASC ASCENDING CASE CAST COLUMN " +
	"COMMIT_SKIP_CHECKPOINT CREATE CSR DBTYPE DEFAULT DESC DESCENDING DISTINCT ELSE END ENDS " +
	"EXISTS FALSE FOR GLOB GROUP HEADERS HINT INDEX IN INSTALL JOIN MACRO MULTI_JOIN NOT NONE " +
	"NULL ON ONLY OPTIONS OPTIONAL OR ORDER PRIMARY PROFILE ROLLBACK_SKIP_CHECKPOINT SORTED " +
	"SHORTEST STARTS TABLE THEN TRAIL TRUE UNION UNWIND WHEN WHERE WITH WSHORTEST XOR SINGLE")

// keywordWords is every word the dialect gives a meaning to. The printer
// backtick-quotes a name that matches one, so printed output never depends on
// a keyword being read as a name.
var keywordWords = wordSet("ADD ALL ALTER ANALYZE AND ANY AS ASC ASCENDING ATTACH BEGIN BY " +
	"CALL CASE CAST CHECKPOINT COLUMN COMMENT COMMIT CONTAINS COPY COUNT CREATE CSR CYCLE " +
	"DATABASE DBTYPE DECIMAL DEFAULT DELETE DESC DESCENDING DETACH DISTINCT DROP ELSE END ENDS " +
	"EXISTS EXPLAIN EXPORT EXTENSION FALSE FOR FORCE FOREACH FROM GLOB GRAPH GROUP HASH HEADERS " +
	"HINT IF IMPORT IN INCREMENT INDEX INSTALL IS JOIN KEY LIMIT LIST LOAD LOGICAL MACRO MAP " +
	"MATCH MAXVALUE MERGE MINVALUE MULTI_JOIN NO NODE NONE NOT NULL ON ONLY OPTIONAL OPTIONS OR " +
	"ORDER PARTITION PARTITIONS PASSWORD PRIMARY PROFILE PROJECT RANGE READ REL REMOVE RENAME " +
	"RETURN ROLE ROLLBACK SEQUENCE SET SHORTEST SINGLE SKIP SORTED START STARTS STRUCT TABLE " +
	"THEN TO TRAIL TRANSACTION TRUE TYPE UNINSTALL UNION UNWIND UPDATE USE USER WHEN WHERE WITH " +
	"WRITE WSHORTEST XOR YIELD COMMIT_SKIP_CHECKPOINT ROLLBACK_SKIP_CHECKPOINT")

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}
