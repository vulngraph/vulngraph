package cypher

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type lexed struct {
	kind tokenKind
	text string
}

func lexKinds(t *testing.T, q string) []lexed {
	t.Helper()
	toks, err := lex(q)
	require.Nil(t, err, "lex(%q)", q)
	out := make([]lexed, 0, len(toks)-1)
	for _, tk := range toks[:len(toks)-1] {
		out = append(out, lexed{tk.kind, tk.text})
	}
	return out
}

func TestLex_Tokens(t *testing.T) {
	tests := []struct {
		q    string
		want []lexed
	}{
		{"MATCH (n)", []lexed{{tokWord, "MATCH"}, {tokLParen, "("}, {tokWord, "n"}, {tokRParen, ")"}}},
		{"*1..3", []lexed{{tokStar, "*"}, {tokInt, "1"}, {tokDotDot, ".."}, {tokInt, "3"}}},
		{"*..3", []lexed{{tokStar, "*"}, {tokDotDot, ".."}, {tokInt, "3"}}},
		{"1=1SET", []lexed{{tokInt, "1"}, {tokEq, "="}, {tokInt, "1"}, {tokWord, "SET"}}},
		{"1.5SET", []lexed{{tokFloat, "1.5"}, {tokWord, "SET"}}},
		{"1EXPORT", []lexed{{tokInt, "1"}, {tokWord, "EXPORT"}}},
		{"1e5 1E-3 .5 2.5e10 0.0 00.5", []lexed{{tokFloat, "1e5"}, {tokFloat, "1E-3"}, {tokFloat, ".5"}, {tokFloat, "2.5e10"}, {tokFloat, "0.0"}, {tokFloat, "00.5"}}},
		{"1e+5", []lexed{{tokInt, "1"}, {tokWord, "e"}, {tokPlus, "+"}, {tokInt, "5"}}},
		{"n.x", []lexed{{tokWord, "n"}, {tokDot, "."}, {tokWord, "x"}}},
		{"$id $1 $`a b`", []lexed{{tokParam, "id"}, {tokParam, "1"}, {tokParam, "a b"}}},
		{"`Group` `a``b` `n\\`", []lexed{{tokQuoted, "Group"}, {tokQuoted, "a`b"}, {tokQuoted, `n\`}}},
		{`'it\'s' "a\"b" 'é\U0001F600\x41\N'`, []lexed{{tokString, "it's"}, {tokString, `a"b`}, {tokString, "é😀\\x41\n"}}},
		{"<> <= >= =~ << >> != ! <-", []lexed{{tokNeq, "<>"}, {tokLe, "<="}, {tokGe, ">="}, {tokRegex, "=~"}, {tokShiftL, "<<"}, {tokShiftR, ">>"}, {tokBangEq, "!="}, {tokBang, "!"}, {tokLt, "<"}, {tokMinus, "-"}}},
		{"a—b⟩", []lexed{{tokWord, "a"}, {tokMinus, "—"}, {tokWord, "b"}, {tokGt, "⟩"}}},
		{"x // comment\r\ny // at eof", []lexed{{tokWord, "x"}, {tokWord, "y"}}},
		{"n.url = 'https://x/*'", []lexed{{tokWord, "n"}, {tokDot, "."}, {tokWord, "url"}, {tokEq, "="}, {tokString, "https://x/*"}}},
		{"a$b _x é1", []lexed{{tokWord, "a$b"}, {tokWord, "_x"}, {tokWord, "é1"}}},
		{" x　", []lexed{{tokWord, "x"}}},
	}
	for _, tt := range tests {
		t.Run(tt.q, func(t *testing.T) {
			assert.Equal(t, tt.want, lexKinds(t, tt.q))
		})
	}
}

func TestLex_Positions(t *testing.T) {
	toks, err := lex("MATCH (n)\n  RETURN é, n")
	require.Nil(t, err)
	want := []Pos{{0, 1, 1}, {6, 1, 7}, {7, 1, 8}, {8, 1, 9}, {12, 2, 3}, {19, 2, 10}, {21, 2, 11}, {23, 2, 13}, {24, 2, 14}}
	require.Len(t, toks, len(want))
	for i, p := range want {
		assert.Equal(t, p, toks[i].pos, "token %d %q", i, toks[i].text)
	}
}

func TestLex_Errors(t *testing.T) {
	tests := []struct {
		q    string
		code string
		col  int
	}{
		{"MATCH (n) /* c */ RETURN n", CodeUnsupportedComment, 11},
		{"RETURN 1 // x\rDELETE", CodeUnsupportedComment, 10},
		{"RETURN 1 // x\r", CodeUnsupportedComment, 10},
		{"RETURN 'abc", CodeUnterminatedString, 8},
		{`RETURN "a\"`, CodeUnterminatedString, 8},
		{"RETURN `abc", CodeUnterminatedIdentifier, 8},
		{`RETURN 'a\q'`, CodeInvalidEscape, 10},
		{`RETURN '\u12'`, CodeInvalidEscape, 9},
		{`RETURN 'a\`, CodeInvalidEscape, 10},
		{"RETURN 007", CodeInvalidNumber, 8},
		{"RETURN 1e999", CodeInvalidNumber, 8},
		{"RETURN $", CodeUnexpectedToken, 8},
		{"RETURN $01", CodeInvalidNumber, 8},
		{"RETURN #", CodeInvalidCharacter, 8},
		{"RETURN '\xff'", CodeInvalidCharacter, 9},
	}
	for _, tt := range tests {
		t.Run(tt.q, func(t *testing.T) {
			_, err := lex(tt.q)
			require.NotNil(t, err)
			assert.Equal(t, tt.code, err.Code, err.Error())
			assert.Equal(t, tt.col, err.Pos.Col, err.Error())
		})
	}
}
