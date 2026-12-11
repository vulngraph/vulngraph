package cypher

import "strings"

// tokenKind classifies a token. Keywords are not their own kind: a bare word
// is tokWord, and the parser decides from context whether it is a keyword,
// because most the dialect keywords (MATCH, COUNT, LIMIT, TYPE, …) are also valid
// names.
type tokenKind int

const (
	tokEOF    tokenKind = iota
	tokWord             // bare identifier or keyword
	tokQuoted           // backtick-quoted name; never a keyword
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
// Most are legal names in the dialect grammar, but refusing them outright keeps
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

// reservedWords are the dialect keywords that are not in its
// iC_NonReservedKeywords rule (EngineDB src/antlr4/keywords.txt minus
// Cypher.g4's non-reserved list, at the tag scripts/fetch-ladybug.sh pins).
// None may be a bare variable, label, property or function name; GROUP is the
// one the schema meets, so labels write it `Group`.
var reservedWords = wordSet("ACYCLIC ANY ALL AND ASC ASCENDING CASE CAST COLUMN " +
	"COMMIT_SKIP_CHECKPOINT CREATE CSR DBTYPE DEFAULT DESC DESCENDING DISTINCT ELSE END ENDS " +
	"EXISTS FALSE FOR GLOB GROUP HEADERS HINT INDEX IN INSTALL JOIN MACRO MULTI_JOIN NOT NONE " +
	"NULL ON ONLY OPTIONS OPTIONAL OR ORDER PRIMARY PROFILE ROLLBACK_SKIP_CHECKPOINT SORTED " +
	"SHORTEST STARTS TABLE THEN TRAIL TRUE UNION UNWIND WHEN WHERE WITH WSHORTEST XOR SINGLE")

// quoteName returns name bare when it lexes as a plain identifier that is
// neither reserved nor forbidden, and backtick-quoted otherwise. Non-reserved
// keywords (count, type, limit, …) print bare: the parser reads every
// position a name is printed in as a name.
func quoteName(name string) string {
	if name == "" {
		return ""
	}
	if up := strings.ToUpper(name); isPlainIdent(name) && !reservedWords[up] && !forbiddenWords[up] {
		return name
	}
	return "`" + strings.ReplaceAll(name, "`", "``") + "`"
}

func isPlainIdent(s string) bool {
	for i, r := range s {
		if i == 0 && !isIdentStart(r) || i > 0 && !isIdentPart(r) {
			return false
		}
	}
	return s != ""
}

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}
